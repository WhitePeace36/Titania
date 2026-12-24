/*
 * Wave 1369: ARC Raiders ARAV2010 Dual-Clock Jitter & Whole-Codebase Clock-Pair Siblings.
 * Verifies:
 *  - NtQueryInformationProcess(cls=88) ProcessUptimeInformation (6000+ iterations):
 *    QueryUnbiasedTime <= QueryInterruptTime, Uptime <= TimeSinceCreation,
 *    SuspendedTime == TimeSinceCreation - Uptime, SuspendedTime monotonically non-decreasing
 *    (zero 1->0 / 0->1 oscillation).
 *  - NtQueryInformationProcess(cls=64) ProcessTelemetryIdInformation consistency with cls=88.
 *  - NtPowerInformation(14 LastWakeTime, 15 LastSleepTime) in normal & TITANIA_TEST_SUSPEND_OFFSET_MS=5000 modes.
 *  - RtlGetInterruptTimePrecise, RtlGetMultiTimePrecise, QueryInterruptTimePrecise,
 *    QueryUnbiasedInterruptTimePrecise, QueryInterruptTime, QueryUnbiasedInterruptTime,
 *    RtlQueryUnbiasedInterruptTime, and KUSER_SHARED_DATA consistency (both normal and
 *    TITANIA_TEST_NO_TICK_UPDATER=1 modes).
 *  - Jitter-free SystemTimeOfDayInformation.BootTime, ProcessTimes.CreationTime,
 *    GetThreadTimes.CreationTime, NetStatisticsGet, and NetRemoteTOD clock domain.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct {
    ULONG HeaderSize, ProcessId;
    uint64_t ProcessStartKey, CreateTime, CreateInterruptTime, CreateUnbiasedInterruptTime;
    uint64_t ProcessSequenceNumber, SessionCreateTime;
    ULONG SessionId, BootId, ImageChecksum, ImageTimeDateStamp;
    ULONG UserSidOffset, ImagePathOffset, PackageNameOffset, RelativeAppNameOffset, CommandLineOffset, Pad;
} PTI_T;

typedef struct {
    uint64_t QueryInterruptTime, QueryUnbiasedTime, EndInterruptTime;
    uint64_t TimeSinceCreation, Uptime, SuspendedTime;
    ULONG Flags, Pad;
} PUI_T;

typedef struct {
    int64_t CreateTime, ExitTime, KernelTime, UserTime;
} KUT_T;

typedef struct {
    int64_t BootTime, CurrentTime, TimeZoneBias;
    ULONG TimeZoneId, Reserved;
    uint64_t BootTimeBias, SleepTimeBias;
} STOD_T;

typedef struct {
    DWORD tod_elapsedt, tod_msecs, tod_hours, tod_mins, tod_secs, tod_hunds;
    LONG tod_timezone;
    DWORD tod_tinterval, tod_day, tod_month, tod_year, tod_weekday;
} TOD_T;

typedef NTSTATUS (WINAPI *pNtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtPowerInformation)(ULONG, void *, ULONG, void *, ULONG);
typedef ULONG64  (WINAPI *pRtlGetInterruptTimePrecise)(ULONG64 *);
typedef NTSTATUS (WINAPI *pRtlGetMultiTimePrecise)(ULONG64 *, ULONG, ULONG *);
typedef BOOLEAN  (WINAPI *pRtlQueryUnbiasedInterruptTime)(ULONGLONG *);
typedef void     (WINAPI *pQueryInterruptTime)(ULONGLONG *);
typedef void     (WINAPI *pQueryInterruptTimePrecise)(ULONGLONG *);
typedef void     (WINAPI *pQueryUnbiasedInterruptTimePrecise)(ULONGLONG *);
typedef DWORD    (WINAPI *pNetStatisticsGet)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPBYTE *);
typedef DWORD    (WINAPI *pNetRemoteTOD)(LPCWSTR, LPBYTE *);
typedef DWORD    (WINAPI *pNetApiBufferFree)(LPVOID);

static ULONGLONG kuser_bias(void) { return *(const volatile ULONGLONG *)(uintptr_t)(0x7FFE0000 + 0x3B0); }

static ULONGLONG ft_u64(FILETIME ft)
{
    return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static void check_uptime_and_telemetry(pNtQueryInformationProcess pQip, int iters, int expect_suspend_ms)
{
    PTI_T pti0;
    ULONG rl = 0;
    memset(&pti0, 0, sizeof pti0);
    NTSTATUS st = pQip(GetCurrentProcess(), 64, &pti0, sizeof pti0, &rl);
    CHECK(st == 0 && rl == sizeof(pti0), "cls=64 st=%#lx rl=%lu", (unsigned long)st, (unsigned long)rl);
    CHECK(pti0.CreateUnbiasedInterruptTime <= pti0.CreateInterruptTime,
          "cls=64 CreateUnbiased %llu > CreateInterrupt %llu",
          (unsigned long long)pti0.CreateUnbiasedInterruptTime,
          (unsigned long long)pti0.CreateInterruptTime);
    CHECK(pti0.SessionCreateTime <= pti0.CreateTime,
          "cls=64 SessionCreateTime %llu > CreateTime %llu",
          (unsigned long long)pti0.SessionCreateTime, (unsigned long long)pti0.CreateTime);

    int pti_jitter = 0;
    for (int i = 0; i < 64; i++) {
        PTI_T pti;
        memset(&pti, 0, sizeof pti);
        if (pQip(GetCurrentProcess(), 64, &pti, sizeof pti, &rl) != 0 ||
            pti.CreateTime != pti0.CreateTime ||
            pti.CreateInterruptTime != pti0.CreateInterruptTime ||
            pti.CreateUnbiasedInterruptTime != pti0.CreateUnbiasedInterruptTime ||
            pti.SessionCreateTime != pti0.SessionCreateTime) {
            pti_jitter++;
        }
    }
    CHECK(pti_jitter == 0, "cls=64 fields jittered %d times", pti_jitter);

    PUI_T prev;
    memset(&prev, 0, sizeof prev);
    int bad_inv = 0, bad_mono = 0, bad_osc = 0, bad_create = 0;
    uint64_t first_susp = 0;
    for (int i = 0; i < iters; i++) {
        PUI_T pui;
        memset(&pui, 0, sizeof pui);
        st = pQip(GetCurrentProcess(), 88, &pui, sizeof pui, &rl);
        if (st != 0 || rl != sizeof(pui)) { bad_inv++; break; }
        if (pui.QueryUnbiasedTime > pui.QueryInterruptTime ||
            pui.Uptime > pui.TimeSinceCreation ||
            pui.SuspendedTime != pui.TimeSinceCreation - pui.Uptime) {
            bad_inv++;
        }
        if (pti0.CreateInterruptTime > pui.QueryInterruptTime ||
            pti0.CreateUnbiasedInterruptTime > pui.QueryUnbiasedTime) {
            bad_create++;
        }
        if (i == 0) {
            first_susp = pui.SuspendedTime;
        } else {
            if (pui.QueryInterruptTime < prev.QueryInterruptTime ||
                pui.QueryUnbiasedTime < prev.QueryUnbiasedTime ||
                pui.SuspendedTime < prev.SuspendedTime) {
                bad_mono++;
            }
            /* On a non-suspending test run, SuspendedTime must not flip by 1 tick. */
            if (pui.SuspendedTime != first_susp &&
                (pui.SuspendedTime - first_susp) < 10000ull) {
                bad_osc++;
            }
        }
        prev = pui;
    }
    CHECK(bad_inv == 0, "cls=88 invariant violations: %d", bad_inv);
    CHECK(bad_create == 0, "cls=64/88 create>query violations: %d", bad_create);
    CHECK(bad_mono == 0, "cls=88 monotonicity violations: %d", bad_mono);
    CHECK(bad_osc == 0, "cls=88 SuspendedTime jitter/oscillation: %d", bad_osc);

    if (expect_suspend_ms > 0) {
        /* Pre-start suspend (TITANIA_TEST_SUSPEND_OFFSET_MS=5000): bias is in CreateInterruptTime - CreateUnbiasedInterruptTime,
         * so SuspendedTime since process creation MUST be 0 (matching Win11). */
        ULONGLONG bias = kuser_bias();
        CHECK(first_susp == 0,
              "cls=88 pre-start suspend SuspendedTime=%llu want 0",
              (unsigned long long)first_susp);
        CHECK(pti0.CreateInterruptTime - pti0.CreateUnbiasedInterruptTime == bias,
              "cls=64 pre-start create bias=%llu != page_bias=%llu",
              (unsigned long long)(pti0.CreateInterruptTime - pti0.CreateUnbiasedInterruptTime),
              (unsigned long long)bias);
    }
}

static void check_power_sleep_wake(pNtPowerInformation pPow, pNtQueryInformationProcess pQip, int expect_suspend_ms)
{
    ULONGLONG wake0 = 0xdeadbeef, sleep0 = 0xdeadbeef;
    NTSTATUS s1 = pPow(14 /* LastWakeTime */, NULL, 0, &wake0, sizeof wake0);
    NTSTATUS s2 = pPow(15 /* LastSleepTime */, NULL, 0, &sleep0, sizeof sleep0);
    CHECK(s1 == 0 && s2 == 0, "NtPowerInformation(14/15) failed: %#lx %#lx", (unsigned long)s1, (unsigned long)s2);

    PUI_T pui;
    ULONG rl = 0;
    memset(&pui, 0, sizeof pui);
    CHECK(pQip(GetCurrentProcess(), 88, &pui, sizeof pui, &rl) == 0, "cls=88 for power cross-check");
    ULONGLONG bias = kuser_bias();

    if (expect_suspend_ms > 0) {
        ULONGLONG min_bias = (ULONGLONG)expect_suspend_ms * 10000ull - 1000ull;
        CHECK(bias >= min_bias, "suspend mode page_bias=%llu < %llu", (unsigned long long)bias, (unsigned long long)min_bias);
        CHECK(sleep0 > 0 && wake0 > sleep0 && wake0 <= pui.QueryInterruptTime,
              "suspend mode sleep=%llu wake=%llu now=%llu",
              (unsigned long long)sleep0, (unsigned long long)wake0, (unsigned long long)pui.QueryInterruptTime);
        CHECK(wake0 - sleep0 == bias,
              "suspend mode wake-sleep=%llu != bias=%llu",
              (unsigned long long)(wake0 - sleep0), (unsigned long long)bias);
        CHECK(pui.SuspendedTime <= wake0 - sleep0,
              "suspend mode SuspendedTime=%llu > wake-sleep=%llu",
              (unsigned long long)pui.SuspendedTime, (unsigned long long)(wake0 - sleep0));
    } else if (bias == 0) {
        CHECK(wake0 == 0 && sleep0 == 0, "normal bias==0: wake=%llu sleep=%llu want 0",
              (unsigned long long)wake0, (unsigned long long)sleep0);
    } else {
        CHECK(sleep0 > 0 && wake0 > sleep0 && wake0 <= pui.QueryInterruptTime,
              "normal bias>0: sleep=%llu wake=%llu now=%llu",
              (unsigned long long)sleep0, (unsigned long long)wake0, (unsigned long long)pui.QueryInterruptTime);
        CHECK(wake0 - sleep0 == bias, "normal bias>0: wake-sleep=%llu != bias=%llu",
              (unsigned long long)(wake0 - sleep0), (unsigned long long)bias);
    }

    int changed = 0;
    for (int i = 0; i < 64; i++) {
        ULONGLONG w = 0, sl = 0;
        if (pPow(14, NULL, 0, &w, sizeof w) != 0 || pPow(15, NULL, 0, &sl, sizeof sl) != 0 ||
            w != wake0 || sl != sleep0) {
            changed++;
        }
    }
    CHECK(changed == 0, "LastWakeTime/LastSleepTime drifted %d times across repeated calls", changed);
}

static void check_precise_and_kuser(int no_updater, int expect_suspend_ms)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = GetModuleHandleA("kernel32.dll");

    pRtlGetInterruptTimePrecise pRtlItp = (pRtlGetInterruptTimePrecise)GetProcAddress(nt, "RtlGetInterruptTimePrecise");
    pRtlGetMultiTimePrecise pRtlMtp = (pRtlGetMultiTimePrecise)GetProcAddress(nt, "RtlGetMultiTimePrecise");
    pRtlQueryUnbiasedInterruptTime pRtlUb = (pRtlQueryUnbiasedInterruptTime)GetProcAddress(nt, "RtlQueryUnbiasedInterruptTime");
    pQueryInterruptTime pQit = (pQueryInterruptTime)GetProcAddress(kb, "QueryInterruptTime");
    pQueryInterruptTimePrecise pQitp = (pQueryInterruptTimePrecise)GetProcAddress(kb, "QueryInterruptTimePrecise");
    pQueryUnbiasedInterruptTimePrecise pQuitp = (pQueryUnbiasedInterruptTimePrecise)GetProcAddress(kb, "QueryUnbiasedInterruptTimePrecise");

    CHECK(pRtlItp && pRtlMtp && pRtlUb && pQit && pQitp && pQuitp,
          "missing clock export(s)");
    if (!pRtlItp || !pRtlMtp || !pRtlUb || !pQit || !pQitp || !pQuitp) return;

    ULONGLONG bias = kuser_bias();
    int bad_itp = 0, bad_mtp = 0, bad_qitp = 0;
    for (int i = 0; i < 2000; i++) {
        LARGE_INTEGER q0, q1;
        ULONG64 pc = 0;
        QueryPerformanceCounter(&q0);
        ULONG64 itp = pRtlItp(&pc);
        QueryPerformanceCounter(&q1);
        if (itp != pc || pc < (ULONG64)q0.QuadPart || pc > (ULONG64)q1.QuadPart) bad_itp++;

        ULONG64 buf[4] = { 0, 0, 0, 0 };
        ULONG rt = 0;
        NTSTATUS st = pRtlMtp(buf, 0x7u, &rt);
        if (st != 0 || rt != 0x7u || buf[0] != buf[1] || buf[2] > buf[0] ||
            (no_updater ? 0 : (buf[0] - buf[2] != bias))) {
            bad_mtp++;
        }

        /* the unbiased time lies between two readings of the other clock, however long the thread is off the processor between them
         * (once for certain). Bug of the test: two readings taken for one moment, 5 ms apart at most */
        ULONGLONG it2 = 0, ub2 = 0, it3 = 0;
        pQitp(&it2);
        if (i == 1000) Sleep(10);
        pQuitp(&ub2);
        pQitp(&it3);
        if (ub2 > it3) bad_qitp++;
        if (!no_updater && (it2 > ub2 + bias || ub2 + bias > it3)) bad_qitp++;
    }
    CHECK(bad_itp == 0, "RtlGetInterruptTimePrecise mismatches: %d", bad_itp);
    CHECK(bad_mtp == 0, "RtlGetMultiTimePrecise mismatches: %d", bad_mtp);
    CHECK(bad_qitp == 0, "Query*InterruptTimePrecise mismatches: %d", bad_qitp);

    /* Verify RtlGetMultiTimePrecise NULL/unwritable buffer checks and subset masks */
    {
        ULONG rt = 0x99;
        ULONG64 single[3] = { 0, 0, 0 };
        CHECK(pRtlMtp(NULL, 0x7u, &rt) == (NTSTATUS)0xC000000Du, "RtlGetMultiTimePrecise(NULL) should fail");
        CHECK(pRtlMtp((ULONG64 *)(uintptr_t)0x1, 0x7u, &rt) == (NTSTATUS)0xC0000005u,
              "RtlGetMultiTimePrecise(bad ret_buf) should return STATUS_ACCESS_VIOLATION");
        CHECK(pRtlMtp(single, 0x7u, (ULONG *)(uintptr_t)0x1) == (NTSTATUS)0xC0000005u,
              "RtlGetMultiTimePrecise(bad ret_types) should return STATUS_ACCESS_VIOLATION");
        CHECK(pRtlMtp(single, 0x5u, &rt) == 0 && rt == 0x5u && single[1] <= single[0],
              "RtlGetMultiTimePrecise(0x5) rt=%#lx intr=%llu unb=%llu",
              (unsigned long)rt, (unsigned long long)single[0], (unsigned long long)single[1]);
        if (expect_suspend_ms > 0) {
            CHECK(single[0] - single[1] == bias,
                  "RtlGetMultiTimePrecise(0x5) suspend diff=%llu != bias=%llu",
                  (unsigned long long)(single[0] - single[1]), (unsigned long long)bias);
        }
    }

    /* Live advancement check (critical for TITANIA_TEST_NO_TICK_UPDATER=1 fallback paths) */
    {
        ULONGLONG it0 = 0, it1 = 0, ub0 = 0, ub1 = 0, rub0 = 0, rub1 = 0;
        pQit(&it0);
        CHECK(QueryUnbiasedInterruptTime(&ub0), "QueryUnbiasedInterruptTime(0)");
        CHECK(pRtlUb(&rub0), "RtlQueryUnbiasedInterruptTime(0)");
        Sleep(20);
        pQit(&it1);
        CHECK(QueryUnbiasedInterruptTime(&ub1), "QueryUnbiasedInterruptTime(1)");
        CHECK(pRtlUb(&rub1), "RtlQueryUnbiasedInterruptTime(1)");
        CHECK(it1 > it0 && ub1 > ub0 && rub1 > rub0,
              "clocks did not advance across Sleep(20): it=%llu->%llu ub=%llu->%llu rub=%llu->%llu",
              (unsigned long long)it0, (unsigned long long)it1,
              (unsigned long long)ub0, (unsigned long long)ub1,
              (unsigned long long)rub0, (unsigned long long)rub1);
        CHECK(ub0 <= it0 + 50000ull && ub1 <= it1 + 50000ull && rub1 <= it1 + 50000ull,
              "unbiased exceeded biased");
    }
}

static void check_boot_and_creation_stability(pNtQuerySystemInformation pQsi, pNtQueryInformationProcess pQip)
{
    /* 1. SystemTimeOfDayInformation.BootTime */
    STOD_T tod0;
    ULONG rl = 0;
    memset(&tod0, 0, sizeof tod0);
    CHECK(pQsi(3, &tod0, sizeof tod0, &rl) == 0 && tod0.BootTime > 0 && tod0.BootTime <= tod0.CurrentTime,
          "SystemTimeOfDayInformation initial failed");
    int tod_jitter = 0;
    for (int i = 0; i < 200; i++) {
        STOD_T tod;
        memset(&tod, 0, sizeof tod);
        if (pQsi(3, &tod, sizeof tod, &rl) != 0 || tod.BootTime != tod0.BootTime) tod_jitter++;
    }
    CHECK(tod_jitter == 0, "SystemTimeOfDayInformation.BootTime jittered %d/200 times", tod_jitter);

    /* 2. ProcessTimes (cls=4) and GetProcessTimes CreationTime */
    KUT_T kut0;
    memset(&kut0, 0, sizeof kut0);
    CHECK(pQip(GetCurrentProcess(), 4, &kut0, sizeof kut0, &rl) == 0 && kut0.CreateTime > 0,
          "ProcessTimes(cls=4) initial failed");
    FILETIME pc0 = { 0, 0 }, pe0 = { 0, 0 }, pk0 = { 0, 0 }, pu0 = { 0, 0 };
    CHECK(GetProcessTimes(GetCurrentProcess(), &pc0, &pe0, &pk0, &pu0), "GetProcessTimes failed");
    CHECK((uint64_t)kut0.CreateTime == ft_u64(pc0),
          "ProcessTimes.CreateTime %llu != GetProcessTimes %llu",
          (unsigned long long)kut0.CreateTime, (unsigned long long)ft_u64(pc0));
    int pt_jitter = 0;
    for (int i = 0; i < 200; i++) {
        KUT_T kut;
        memset(&kut, 0, sizeof kut);
        if (pQip(GetCurrentProcess(), 4, &kut, sizeof kut, &rl) != 0 || kut.CreateTime != kut0.CreateTime) pt_jitter++;
    }
    CHECK(pt_jitter == 0, "ProcessTimes.CreationTime jittered %d/200 times", pt_jitter);

    /* 3. GetThreadTimes CreationTime */
    FILETIME tc0 = { 0, 0 }, te0 = { 0, 0 }, tk0 = { 0, 0 }, tu0 = { 0, 0 };
    CHECK(GetThreadTimes(GetCurrentThread(), &tc0, &te0, &tk0, &tu0) && ft_u64(tc0) > 0,
          "GetThreadTimes initial failed");
    int tt_jitter = 0;
    for (int i = 0; i < 200; i++) {
        FILETIME tc, te, tk, tu;
        if (!GetThreadTimes(GetCurrentThread(), &tc, &te, &tk, &tu) || ft_u64(tc) != ft_u64(tc0)) tt_jitter++;
    }
    CHECK(tt_jitter == 0, "GetThreadTimes.CreationTime jittered %d/200 times", tt_jitter);

    /* 4. NetStatisticsGet & NetRemoteTOD */
    HMODULE hnet = LoadLibraryA("netapi32.dll");
    CHECK(hnet != NULL, "LoadLibrary(netapi32.dll)");
    if (hnet) {
        pNetStatisticsGet pStat = (pNetStatisticsGet)GetProcAddress(hnet, "NetStatisticsGet");
        pNetRemoteTOD pTod = (pNetRemoteTOD)GetProcAddress(hnet, "NetRemoteTOD");
        pNetApiBufferFree pFree = (pNetApiBufferFree)GetProcAddress(hnet, "NetApiBufferFree");
        CHECK(pStat && pTod && pFree, "netapi32 exports missing");
        if (pStat && pTod && pFree) {
            LPBYTE buf = NULL;
            LONGLONG wk0 = 0;
            DWORD sv0 = 0;
            CHECK(pStat(NULL, L"LanmanWorkstation", 0, 0, &buf) == 0 && buf != NULL, "NetStatisticsGet wksta");
            if (buf) { memcpy(&wk0, buf, sizeof wk0); pFree(buf); buf = NULL; }
            CHECK(pStat(NULL, L"LanmanServer", 0, 0, &buf) == 0 && buf != NULL, "NetStatisticsGet srv");
            if (buf) { memcpy(&sv0, buf, sizeof sv0); pFree(buf); buf = NULL; }
            int net_jitter = 0;
            for (int i = 0; i < 50; i++) {
                LONGLONG wk = 0;
                DWORD sv = 0;
                if (pStat(NULL, L"LanmanWorkstation", 0, 0, &buf) == 0 && buf) {
                    memcpy(&wk, buf, sizeof wk); pFree(buf); buf = NULL;
                } else net_jitter++;
                if (pStat(NULL, L"LanmanServer", 0, 0, &buf) == 0 && buf) {
                    memcpy(&sv, buf, sizeof sv); pFree(buf); buf = NULL;
                } else net_jitter++;
                if (wk != wk0 || sv != sv0) net_jitter++;
            }
            CHECK(net_jitter == 0, "NetStatisticsGet start time jittered %d times", net_jitter);

            DWORD t0 = GetTickCount();
            CHECK(pTod(NULL, &buf) == 0 && buf != NULL, "NetRemoteTOD");
            DWORD t1 = GetTickCount();
            if (buf) {
                TOD_T tod;
                memcpy(&tod, buf, sizeof tod);
                pFree(buf);
                CHECK((DWORD)(tod.tod_msecs - t0) <= (DWORD)(t1 - t0) + 100u,
                      "NetRemoteTOD.tod_msecs=%lu outside GetTickCount [%lu, %lu]",
                      (unsigned long)tod.tod_msecs, (unsigned long)t0, (unsigned long)t1);
            }
        }
        FreeLibrary(hnet);
    }
}

static void check_live_suspend(pNtQueryInformationProcess pQip, pNtPowerInformation pPow)
{
    /* Establish baseline before the simulated 2000ms@150ms resume fires */
    ULONGLONG wake0 = 0, sleep0 = 0;
    CHECK(pPow(14, NULL, 0, &wake0, sizeof wake0) == 0 &&
          pPow(15, NULL, 0, &sleep0, sizeof sleep0) == 0,
          "live-suspend initial NtPowerInformation(14/15)");

    PUI_T prev;
    ULONG rl = 0;
    memset(&prev, 0, sizeof prev);
    CHECK(pQip(GetCurrentProcess(), 88, &prev, sizeof prev, &rl) == 0, "live-suspend initial cls=88");
    CHECK(prev.SuspendedTime == 0, "live-suspend initial SuspendedTime=%llu want 0",
          (unsigned long long)prev.SuspendedTime);

    int bad_inv = 0, bad_mono = 0, saw_jump = 0;
    uint64_t start_unb = prev.QueryUnbiasedTime;
    PUI_T cur = prev;
    while (cur.QueryUnbiasedTime - start_unb < 30000000ull /* 3 s timeout */) {
        memset(&cur, 0, sizeof cur);
        if (pQip(GetCurrentProcess(), 88, &cur, sizeof cur, &rl) != 0) { bad_inv++; break; }
        if (cur.QueryUnbiasedTime > cur.QueryInterruptTime ||
            cur.Uptime > cur.TimeSinceCreation ||
            cur.SuspendedTime != cur.TimeSinceCreation - cur.Uptime) {
            bad_inv++;
        }
        if (cur.QueryInterruptTime < prev.QueryInterruptTime ||
            cur.QueryUnbiasedTime < prev.QueryUnbiasedTime ||
            cur.SuspendedTime < prev.SuspendedTime) {
            bad_mono++;
        }
        prev = cur;
        if (cur.SuspendedTime >= 19000000ull) { saw_jump = 1; break; }
        Sleep(1);
    }
    CHECK(bad_inv == 0, "live-suspend cls=88 invariant violations: %d", bad_inv);
    CHECK(bad_mono == 0, "live-suspend cls=88 monotonicity violations: %d", bad_mono);
    CHECK(saw_jump == 1, "live-suspend never observed 2000ms jump (final SuspendedTime=%llu)",
          (unsigned long long)cur.SuspendedTime);
    CHECK(cur.SuspendedTime >= 19900000ull && cur.SuspendedTime <= 20100000ull,
          "live-suspend SuspendedTime=%llu want ~20000000", (unsigned long long)cur.SuspendedTime);

    /* Confirm stability across 200 post-resume iterations */
    int post_drift = 0;
    for (int i = 0; i < 200; i++) {
        PUI_T pui;
        memset(&pui, 0, sizeof pui);
        if (pQip(GetCurrentProcess(), 88, &pui, sizeof pui, &rl) != 0 ||
            pui.SuspendedTime != cur.SuspendedTime ||
            pui.QueryUnbiasedTime > pui.QueryInterruptTime ||
            pui.Uptime > pui.TimeSinceCreation) {
            post_drift++;
        }
    }
    CHECK(post_drift == 0, "live-suspend post-resume drift: %d", post_drift);

    ULONGLONG wake1 = 0, sleep1 = 0;
    CHECK(pPow(14, NULL, 0, &wake1, sizeof wake1) == 0 &&
          pPow(15, NULL, 0, &sleep1, sizeof sleep1) == 0,
          "live-suspend post NtPowerInformation(14/15)");
    CHECK(sleep1 > 0 && wake1 > sleep1 && wake1 <= cur.QueryInterruptTime + 5000000ull,
          "live-suspend sleep=%llu wake=%llu now=%llu",
          (unsigned long long)sleep1, (unsigned long long)wake1, (unsigned long long)cur.QueryInterruptTime);
    ULONGLONG dur = wake1 - sleep1;
    CHECK(dur >= 19900000ull && dur <= 20100000ull,
          "live-suspend LastWakeTime-LastSleepTime=%llu want ~20000000", (unsigned long long)dur);
}

static void check_behind_time_ns(pNtQueryInformationProcess pQip)
{
    PTI_T pti;
    PUI_T p0, p1;
    ULONG rl = 0;
    memset(&pti, 0, sizeof pti);
    memset(&p0, 0, sizeof p0);
    memset(&p1, 0, sizeof p1);
    CHECK(pQip(GetCurrentProcess(), 64, &pti, sizeof pti, &rl) == 0, "behind cls=64");
    CHECK(pti.CreateUnbiasedInterruptTime <= pti.CreateInterruptTime,
          "behind cls=64 CreateUnbiased %llu > CreateInterrupt %llu",
          (unsigned long long)pti.CreateUnbiasedInterruptTime,
          (unsigned long long)pti.CreateInterruptTime);
    CHECK(pQip(GetCurrentProcess(), 88, &p0, sizeof p0, &rl) == 0, "behind cls=88 initial");
    CHECK(pti.CreateInterruptTime <= p0.QueryInterruptTime,
          "behind CreateInterruptTime %llu > QueryInterruptTime %llu",
          (unsigned long long)pti.CreateInterruptTime, (unsigned long long)p0.QueryInterruptTime);

    Sleep(20);
    int bad = 0;
    for (int i = 0; i < 200; i++) {
        memset(&p1, 0, sizeof p1);
        if (pQip(GetCurrentProcess(), 88, &p1, sizeof p1, &rl) != 0 ||
            pti.CreateInterruptTime > p1.QueryInterruptTime ||
            p1.QueryUnbiasedTime > p1.QueryInterruptTime ||
            p1.Uptime > p1.TimeSinceCreation ||
            p1.SuspendedTime != 0) {
            bad++;
        }
    }
    CHECK(bad == 0, "behind cls=88 invariant failures: %d", bad);
    CHECK(p1.TimeSinceCreation > p0.TimeSinceCreation && p1.QueryInterruptTime > p0.QueryInterruptTime,
          "behind cls=88 frozen across Sleep(20): tsc %llu->%llu qit %llu->%llu",
          (unsigned long long)p0.TimeSinceCreation, (unsigned long long)p1.TimeSinceCreation,
          (unsigned long long)p0.QueryInterruptTime, (unsigned long long)p1.QueryInterruptTime);
}

int main(int argc, char **argv)
{
    int mode_suspend = (argc > 1 && strcmp(argv[1], "--suspend") == 0);
    int mode_live_suspend = (argc > 1 && strcmp(argv[1], "--live-suspend") == 0);
    int mode_behind = (argc > 1 && strcmp(argv[1], "--behind") == 0);
    int mode_no_updater = (argc > 1 && strcmp(argv[1], "--no-updater") == 0);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryInformationProcess pQip = (pNtQueryInformationProcess)GetProcAddress(nt, "NtQueryInformationProcess");
    pNtQuerySystemInformation pQsi = (pNtQuerySystemInformation)GetProcAddress(nt, "NtQuerySystemInformation");
    pNtPowerInformation pPow = (pNtPowerInformation)GetProcAddress(nt, "NtPowerInformation");
    CHECK(pQip && pQsi && pPow, "ntdll exports missing");
    if (!pQip || !pQsi || !pPow) return 1;

    if (mode_suspend) {
        check_uptime_and_telemetry(pQip, 2000, 5000);
        check_power_sleep_wake(pPow, pQip, 5000);
        check_precise_and_kuser(0, 5000);
        check_boot_and_creation_stability(pQsi, pQip);
        if (g_fail == 0) { printf("WAVE_1369_SUSPEND OK\n"); return 0; }
        printf("WAVE_1369_SUSPEND FAIL (%d failures)\n", g_fail);
        return 1;
    }

    if (mode_live_suspend) {
        check_live_suspend(pQip, pPow);
        if (g_fail == 0) { printf("WAVE_1369_LIVE_SUSPEND OK\n"); return 0; }
        printf("WAVE_1369_LIVE_SUSPEND FAIL (%d failures)\n", g_fail);
        return 1;
    }

    if (mode_behind) {
        check_behind_time_ns(pQip);
        if (g_fail == 0) { printf("WAVE_1369_BEHIND OK\n"); return 0; }
        printf("WAVE_1369_BEHIND FAIL (%d failures)\n", g_fail);
        return 1;
    }

    if (mode_no_updater) {
        check_uptime_and_telemetry(pQip, 2000, 0);
        check_precise_and_kuser(1, 0);
        check_boot_and_creation_stability(pQsi, pQip);
        if (g_fail == 0) { printf("WAVE_1369_NO_UPDATER OK\n"); return 0; }
        printf("WAVE_1369_NO_UPDATER FAIL (%d failures)\n", g_fail);
        return 1;
    }

    check_uptime_and_telemetry(pQip, 6000, 0);
    check_power_sleep_wake(pPow, pQip, 0);
    check_precise_and_kuser(0, 0);
    check_boot_and_creation_stability(pQsi, pQip);

    if (g_fail == 0) {
        printf("WAVE_1369_ARC_DUAL_CLOCK OK\n");
        return 0;
    }
    printf("WAVE_1369_ARC_DUAL_CLOCK FAIL (%d failures)\n", g_fail);
    return 1;
}
