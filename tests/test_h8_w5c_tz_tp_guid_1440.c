/*
 * Regression test for Hunt-8 Wave 5C:
 *   H8HP-6  (src/kernel32.cpp): GetTimeZoneInformation/GetDynamicTimeZoneInformation fast warm cache
 *           (0 stat("/etc/localtime") via inotify, no duplicate getenv/time/localtime_r) + live tzfile swap
 *   H8LP-10 (src/threadpool.cpp): O(N) single-pass compaction in jobs_remove (canceling 10,000 queued callbacks)
 *   H8U-11  (src/misc.cpp, src/crypt_msg.cpp, src/mssign32.cpp, etc.): GUID formatting parity + mssign32 fd_io
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static void host_to_win_path(const char *host, WCHAR *out, int cap)
{
    int n = 0;
    if (cap < 4) return;
    out[n++] = L'Z';
    out[n++] = L':';
    for (int i = 0; host[i] && n + 1 < cap; i++)
        out[n++] = (host[i] == '/') ? L'\\' : (WCHAR)(unsigned char)host[i];
    out[n] = 0;
}

static BOOL overwrite_file_bump_mtime(const WCHAR *src, const WCHAR *dst, ULONGLONG bump_100ns)
{
    HANDLE hs = CreateFileW(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hs == INVALID_HANDLE_VALUE) return FALSE;
    BYTE data[4096];
    DWORD rd = 0;
    BOOL ok = ReadFile(hs, data, sizeof data, &rd, NULL) && rd > 0;
    CloseHandle(hs);
    if (!ok) return FALSE;

    HANDLE hd = CreateFileW(dst, GENERIC_WRITE | FILE_WRITE_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hd == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    LARGE_INTEGER z = { 0 };
    FILETIME ft = { 0 };
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    u.QuadPart += bump_100ns;
    ft.dwLowDateTime = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    ok = SetFilePointerEx(hd, z, NULL, FILE_BEGIN) &&
         WriteFile(hd, data, rd, &wr, NULL) && wr == rd &&
         SetEndOfFile(hd) &&
         SetFileTime(hd, NULL, &ft, &ft);
    FlushFileBuffers(hd);
    CloseHandle(hd);
    return ok;
}

/* ---- 1. H8HP-6: TZ cache warm-hit fast path + live /etc/localtime swap + concurrency ---- */
static volatile LONG g_tz_bad = 0;
static LONG g_tz_expected_bias = 0;

static DWORD WINAPI tz_reader_worker(LPVOID unused)
{
    (void)unused;
    for (int i = 0; i < 5000; i++) {
        TIME_ZONE_INFORMATION tz = { 0 };
        DYNAMIC_TIME_ZONE_INFORMATION dtz = { 0 };
        DWORD id1 = GetTimeZoneInformation(&tz);
        DWORD id2 = GetDynamicTimeZoneInformation(&dtz);
        if (id1 == TIME_ZONE_ID_INVALID || id2 == TIME_ZONE_ID_INVALID ||
            tz.Bias != g_tz_expected_bias || dtz.Bias != g_tz_expected_bias) {
            InterlockedIncrement(&g_tz_bad);
        }
    }
    return 0;
}

static void test_h8hp6_tz_cache(const char *arg_tzfile)
{
    typedef BOOL (WINAPI *gtzfy_t)(USHORT, DYNAMIC_TIME_ZONE_INFORMATION *, TIME_ZONE_INFORMATION *);
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    gtzfy_t pGetTimeZoneInformationForYear = hk32 ? (gtzfy_t)GetProcAddress(hk32, "GetTimeZoneInformationForYear") : NULL;

    TIME_ZONE_INFORMATION tz0 = { 0 };
    DYNAMIC_TIME_ZONE_INFORMATION dtz0 = { 0 };
    DWORD id0 = GetTimeZoneInformation(&tz0);
    DWORD did0 = GetDynamicTimeZoneInformation(&dtz0);
    CHECK(id0 != TIME_ZONE_ID_INVALID && did0 != TIME_ZONE_ID_INVALID,
          "H8HP-6: initial TZ queries failed (%lu / %lu)", (unsigned long)id0, (unsigned long)did0);
    CHECK(tz0.Bias == dtz0.Bias, "H8HP-6: Bias mismatch tz=%ld dtz=%ld", (long)tz0.Bias, (long)dtz0.Bias);
    if (arg_tzfile && arg_tzfile[0])
        CHECK(tz0.Bias == 0, "H8HP-6: initial UTC Bias=%ld (expected 0)", (long)tz0.Bias);

    /* Warm cache throughput & consistency */
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    LONG bad_warm = 0;
    for (int i = 0; i < 20000; i++) {
        TIME_ZONE_INFORMATION tz;
        DYNAMIC_TIME_ZONE_INFORMATION dtz;
        DWORD a = GetTimeZoneInformation(&tz);
        DWORD b = GetDynamicTimeZoneInformation(&dtz);
        if (a != id0 || b != did0 || tz.Bias != tz0.Bias || dtz.Bias != dtz0.Bias) bad_warm++;
    }
    QueryPerformanceCounter(&t1);
    double warm_ms = qpc_ms(t0, t1, freq);
    CHECK(bad_warm == 0, "H8HP-6: warm cache inconsistencies=%ld", (long)bad_warm);
    printf("H8HP-6: 40000 warm TZ calls in %.2f ms\n", warm_ms);

    /* Concurrent warm readers (rwlock scaling, zero corruption) */
    g_tz_bad = 0;
    g_tz_expected_bias = tz0.Bias;
    HANDLE thrs[4] = { 0 };
    for (int i = 0; i < 4; i++) thrs[i] = CreateThread(NULL, 0, tz_reader_worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, thrs, TRUE, 10000);
    for (int i = 0; i < 4; i++) if (thrs[i]) CloseHandle(thrs[i]);
    CHECK(g_tz_bad == 0, "H8HP-6: concurrent readers saw %ld bad values", (long)g_tz_bad);

    if (pGetTimeZoneInformationForYear) {
        TIME_ZONE_INFORMATION tzy = { 0 };
        CHECK(pGetTimeZoneInformationForYear(2025, NULL, &tzy), "H8HP-6: GetTimeZoneInformationForYear(2025) failed");
        CHECK(tzy.Bias == tz0.Bias, "H8HP-6: ForYear(2025) Bias=%ld expected %ld", (long)tzy.Bias, (long)tz0.Bias);
    }

    /* Live /etc/localtime swap detection must remain immediate via inotify */
    if (arg_tzfile && arg_tzfile[0]) {
        WCHAR tzfile[1024];
        host_to_win_path(arg_tzfile, tzfile, 1024);

        CHECK(overwrite_file_bump_mtime(L"Z:\\usr\\share\\zoneinfo\\Asia\\Tokyo", tzfile, 100000000ULL),
              "H8HP-6: overwrite tzfile to Tokyo failed err=%lu", (unsigned long)GetLastError());
        TIME_ZONE_INFORMATION tz2 = { 0 };
        DYNAMIC_TIME_ZONE_INFORMATION dtz2 = { 0 };
        CHECK(GetTimeZoneInformation(&tz2) != TIME_ZONE_ID_INVALID, "H8HP-6: Tokyo GetTimeZoneInformation failed");
        CHECK(GetDynamicTimeZoneInformation(&dtz2) != TIME_ZONE_ID_INVALID, "H8HP-6: Tokyo GetDynamicTimeZoneInformation failed");
        CHECK(tz2.Bias == -540 && dtz2.Bias == -540,
              "H8HP-6: live /etc/localtime swap missed! tz2.Bias=%ld dtz2.Bias=%ld (expected -540)",
              (long)tz2.Bias, (long)dtz2.Bias);
        if (pGetTimeZoneInformationForYear) {
            TIME_ZONE_INFORMATION tzy2 = { 0 };
            CHECK(pGetTimeZoneInformationForYear(2025, NULL, &tzy2) && tzy2.Bias == -540,
                  "H8HP-6: Tokyo ForYear Bias=%ld (expected -540)", (long)tzy2.Bias);
        }

        CHECK(overwrite_file_bump_mtime(L"Z:\\usr\\share\\zoneinfo\\UTC", tzfile, 200000000ULL),
              "H8HP-6: restore tzfile to UTC failed err=%lu", (unsigned long)GetLastError());
        TIME_ZONE_INFORMATION tz3 = { 0 };
        CHECK(GetTimeZoneInformation(&tz3) != TIME_ZONE_ID_INVALID && tz3.Bias == 0,
              "H8HP-6: restore UTC missed! tz3.Bias=%ld (expected 0)", (long)tz3.Bias);
    }

    /* SetTimeZoneInformation override round-trip */
    TIME_ZONE_INFORMATION custom = tz0;
    custom.Bias = -180;
    custom.StandardDate.wMonth = 0;
    custom.DaylightDate.wMonth = 0;
    if (SetTimeZoneInformation(&custom)) {
        TIME_ZONE_INFORMATION got = { 0 };
        DWORD cid = GetTimeZoneInformation(&got);
        CHECK(cid == TIME_ZONE_ID_UNKNOWN && got.Bias == -180,
              "H8HP-6: override GetTimeZoneInformation id=%lu Bias=%ld", (unsigned long)cid, (long)got.Bias);
        CHECK(SetTimeZoneInformation(&tz0), "H8HP-6: restore SetTimeZoneInformation failed");
        TIME_ZONE_INFORMATION back = { 0 };
        CHECK(GetTimeZoneInformation(&back) != TIME_ZONE_ID_INVALID && back.Bias == tz0.Bias,
              "H8HP-6: post-restore Bias=%ld expected %ld", (long)back.Bias, (long)tz0.Bias);
    }
}

/* ---- 2. H8LP-10: O(N) threadpool work cancellation (jobs_remove) ---- */
static HANDLE g_tp_started = NULL;
static HANDLE g_tp_release = NULL;
static volatile LONG g_keep_ran = 0;
static volatile LONG g_cancel_ran = 0;

static VOID CALLBACK tp_blocker_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    SetEvent(g_tp_started);
    WaitForSingleObject(g_tp_release, 10000);
}

static VOID CALLBACK tp_keep_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_keep_ran);
}

static VOID CALLBACK tp_cancel_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_cancel_ran);
}

static void test_h8lp10_threadpool_cancel(void)
{
    const int KEEP_HALF = 8000;
    const int CANCEL_N = 12000;

    g_tp_started = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tp_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_keep_ran = 0;
    g_cancel_ran = 0;

    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "H8LP-10: CreateThreadpool failed");
    if (!pool) return;
    SetThreadpoolThreadMaximum(pool, 1);
    CHECK(SetThreadpoolThreadMinimum(pool, 1), "H8LP-10: SetThreadpoolThreadMinimum(1) failed");

    TP_CALLBACK_ENVIRON cbe;
    InitializeThreadpoolEnvironment(&cbe);
    SetThreadpoolCallbackPool(&cbe, pool);

    PTP_WORK w_block = CreateThreadpoolWork(tp_blocker_cb, NULL, &cbe);
    PTP_WORK w_keep = CreateThreadpoolWork(tp_keep_cb, NULL, &cbe);
    PTP_WORK w_cancel = CreateThreadpoolWork(tp_cancel_cb, NULL, &cbe);
    CHECK(w_block && w_keep && w_cancel, "H8LP-10: CreateThreadpoolWork failed");

    /* Occupy the single worker so all 18,000 subsequent jobs stay queued in p->jobs */
    SubmitThreadpoolWork(w_block);
    CHECK(WaitForSingleObject(g_tp_started, 5000) == WAIT_OBJECT_0, "H8LP-10: blocker never started");

    /* Sandwich 10,000 cancelable jobs between two 4,000-job kept runs to hit O(N*K) middle-erase */
    for (int i = 0; i < KEEP_HALF; i++) SubmitThreadpoolWork(w_keep);
    for (int i = 0; i < CANCEL_N; i++) SubmitThreadpoolWork(w_cancel);
    for (int i = 0; i < KEEP_HALF; i++) SubmitThreadpoolWork(w_keep);

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    WaitForThreadpoolWorkCallbacks(w_cancel, TRUE);
    QueryPerformanceCounter(&t1);
    double cancel_ms = qpc_ms(t0, t1, freq);
    printf("H8LP-10: canceled %d middle-queued callbacks (queue=%d) in %.2f ms\n",
           CANCEL_N, KEEP_HALF * 2 + CANCEL_N, cancel_ms);

    /* O(N) compaction takes <2 ms; O(N*K) std::deque::erase takes >100 ms */
    CHECK(cancel_ms < 50.0, "H8LP-10: quadratic jobs_remove! cancel took %.2f ms (limit 50 ms)", cancel_ms);

    SetEvent(g_tp_release);
    WaitForThreadpoolWorkCallbacks(w_block, FALSE);
    WaitForThreadpoolWorkCallbacks(w_keep, FALSE);

    CHECK(g_cancel_ran == 0, "H8LP-10: canceled callbacks ran (%ld != 0)", (long)g_cancel_ran);
    CHECK(g_keep_ran == KEEP_HALF * 2, "H8LP-10: kept callbacks ran=%ld expected=%d", (long)g_keep_ran, KEEP_HALF * 2);

    CloseThreadpoolWork(w_cancel);
    CloseThreadpoolWork(w_keep);
    CloseThreadpoolWork(w_block);
    DestroyThreadpoolEnvironment(&cbe);
    CloseThreadpool(pool);
    CloseHandle(g_tp_started);
    CloseHandle(g_tp_release);
}

/* ---- 3. H8U-11: GUID formatters + mssign32 fd_io sanity ---- */
static void test_h8u11_guid_and_mssign32(void)
{
    /* ole32!StringFromGUID2 + CoCreateInstance (src/misc.cpp) */
    HMODULE hole32 = LoadLibraryA("ole32.dll");
    CHECK(hole32 != NULL, "H8U-11: LoadLibrary(ole32) failed");
    if (hole32) {
        typedef int (WINAPI *sfg2_t)(const GUID *, LPWSTR, int);
        typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
        typedef void (WINAPI *couninit_t)(void);
        typedef HRESULT (WINAPI *cci_t)(const GUID *, void *, DWORD, const GUID *, void **);
        sfg2_t pStringFromGUID2 = (sfg2_t)GetProcAddress(hole32, "StringFromGUID2");
        coinit_t pCoInitializeEx = (coinit_t)GetProcAddress(hole32, "CoInitializeEx");
        couninit_t pCoUninitialize = (couninit_t)GetProcAddress(hole32, "CoUninitialize");
        cci_t pCoCreateInstance = (cci_t)GetProcAddress(hole32, "CoCreateInstance");
        CHECK(pStringFromGUID2 != NULL, "H8U-11: StringFromGUID2 missing");
        if (pStringFromGUID2) {
            static const GUID g = { 0x01234567, 0x89ab, 0xcdef, { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };
            static const GUID g_zero = { 0 };
            WCHAR buf[64] = { 0 };
            int r = pStringFromGUID2(&g, buf, 64);
            CHECK(r == 39, "H8U-11: StringFromGUID2 returned %d (expected 39)", r);
            CHECK(wcscmp(buf, L"{01234567-89AB-CDEF-0123-456789ABCDEF}") == 0,
                  "H8U-11: StringFromGUID2 uppercase braced mismatch");

            r = pStringFromGUID2(&g_zero, buf, 39);
            CHECK(r == 39 && wcscmp(buf, L"{00000000-0000-0000-0000-000000000000}") == 0,
                  "H8U-11: StringFromGUID2 zero GUID mismatch r=%d", r);

            CHECK(pStringFromGUID2(&g, buf, 38) == 0, "H8U-11: StringFromGUID2 cap=38 must return 0");
            CHECK(pStringFromGUID2(&g, buf, 0) == 0, "H8U-11: StringFromGUID2 cap=0 must return 0");
            CHECK(pStringFromGUID2(NULL, buf, 64) == 0, "H8U-11: StringFromGUID2 NULL guid must return 0");
        }
        if (pCoCreateInstance) {
            HRESULT hr_ci = pCoInitializeEx ? pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */) : S_OK;
            static const GUID unk_clsid = { 0xdeadbeef, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc } };
            static const GUID iid_unk = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            void *p = (void *)(ULONG_PTR)0x1234;
            HRESULT hr = pCoCreateInstance(&unk_clsid, NULL, 1, &iid_unk, &p);
            CHECK(hr == (HRESULT)0x80040154L && p == NULL,
                  "H8U-11: CoCreateInstance unknown CLSID hr=0x%08lx p=%p", (unsigned long)hr, p);
            if (SUCCEEDED(hr_ci) && pCoUninitialize) pCoUninitialize();
        }
        FreeLibrary(hole32);
    }

    /* wintrust!WinVerifyTrust (src/crypt_msg.cpp) */
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    CHECK(hwt != NULL, "H8U-11: LoadLibrary(wintrust) failed");
    if (hwt) {
        typedef LONG (WINAPI *wvt_t)(HWND, GUID *, void *);
        wvt_t pWinVerifyTrust = (wvt_t)GetProcAddress(hwt, "WinVerifyTrust");
        CHECK(pWinVerifyTrust != NULL, "H8U-11: WinVerifyTrust missing");
        if (pWinVerifyTrust) {
            GUID act = { 0x00aac56b, 0xcd44, 0x11d0, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
            BYTE wtd[128];
            memset(wtd, 0, sizeof wtd);
            *(DWORD *)wtd = sizeof wtd;
            LONG r = pWinVerifyTrust(NULL, &act, wtd);
            CHECK(r != 0, "H8U-11: WinVerifyTrust(empty WTD) unexpectedly succeeded");
        }
        FreeLibrary(hwt);
    }

    /* mssign32!PvkGetCryptProv -> read_win_file_nofollow -> tt_read_regular_file(..., true) */
    HMODULE hms = LoadLibraryA("mssign32.dll");
    CHECK(hms != NULL, "H8U-11: LoadLibrary(mssign32) failed");
    if (hms) {
        typedef HRESULT (WINAPI *pvk_t)(HWND, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD *, LPWSTR *, ULONG_PTR *);
        pvk_t pPvkGetCryptProv = (pvk_t)GetProcAddress(hms, "PvkGetCryptProv");
        CHECK(pPvkGetCryptProv != NULL, "H8U-11: PvkGetCryptProv missing");
        if (pPvkGetCryptProv) {
            WCHAR tmp_dir[MAX_PATH] = { 0 };
            WCHAR tmp_file[MAX_PATH] = { 0 };
            CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "H8U-11: GetTempPathW failed");
            CHECK(GetTempFileNameW(tmp_dir, L"pvk", 0, tmp_file) != 0, "H8U-11: GetTempFileNameW failed");

            /* Write 32 bytes of non-PVK data so read_win_file_nofollow succeeds (>=24B) and PVK header check fails */
            HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "H8U-11: CreateFileW temp pvk failed");
            if (hf != INVALID_HANDLE_VALUE) {
                BYTE junk[32];
                memset(junk, 0x5A, sizeof junk);
                DWORD wr = 0;
                WriteFile(hf, junk, sizeof junk, &wr, NULL);
                CloseHandle(hf);
            }

            ULONG_PTR hprov = 0;
            DWORD kspec = 0;
            HRESULT hr_reg = pPvkGetCryptProv(NULL, NULL, NULL, 1, tmp_file, NULL, &kspec, NULL, &hprov);
            CHECK(hr_reg != S_OK && hr_reg != (HRESULT)0x80070002L,
                  "H8U-11: PvkGetCryptProv on 32B regular file hr=0x%08lx (expected bad-data, not FILE_NOT_FOUND)",
                  (unsigned long)hr_reg);

            /* Directory must be rejected by S_ISREG -> ERROR_FILE_NOT_FOUND */
            HRESULT hr_dir = pPvkGetCryptProv(NULL, NULL, NULL, 1, tmp_dir, NULL, &kspec, NULL, &hprov);
            CHECK(hr_dir == (HRESULT)0x80070002L,
                  "H8U-11: PvkGetCryptProv on dir hr=0x%08lx (expected 0x80070002)", (unsigned long)hr_dir);

            /* Missing file -> ERROR_FILE_NOT_FOUND */
            DeleteFileW(tmp_file);
            HRESULT hr_miss = pPvkGetCryptProv(NULL, NULL, NULL, 1, tmp_file, NULL, &kspec, NULL, &hprov);
            CHECK(hr_miss == (HRESULT)0x80070002L,
                  "H8U-11: PvkGetCryptProv on missing file hr=0x%08lx (expected 0x80070002)", (unsigned long)hr_miss);
        }
        FreeLibrary(hms);
    }
}

int main(int argc, char **argv)
{
    const char *tzfile = NULL;
    for (int i = 1; i + 1 < argc; i++) {
        if (!strcmp(argv[i], "--tzfile")) tzfile = argv[++i];
    }

    test_h8hp6_tz_cache(tzfile);
    test_h8lp10_threadpool_cancel();
    test_h8u11_guid_and_mssign32();

    if (g_fail) {
        fprintf(stderr, "TEST_H8_W5C_TZ_TP_GUID_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H8_W5C_TZ_TP_GUID_1440 OK\n");
    return 0;
}
