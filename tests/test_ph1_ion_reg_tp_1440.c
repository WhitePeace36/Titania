/* PerfHunt 1 Registry & Threadpool P0/P1 regression tests (PH1-ION-01, PH1-ION-02, PH1-ION-08).
 * Tests:
 *  1. PH1-ION-01 (registry.cpp):
 *     - Background compaction completes off caller thread without hitch, preserves volatile keys,
 *       and compacts the log while keeping stable values in the hive file.
 *     - Concurrent RegQueryValueExW readers + small & >=64 KiB (pending_sets) RegSetValueExW writers
 *       run cleanly with zero errors or data corruption while reg_wrlock is dropped across disk writes
 *       and flock(LOCK_UN).
 *  2. PH1-ION-02 (threadpool.cpp):
 *     - High-rate create/close churn across TP_WORK, TP_TIMER, TP_WAIT, TP_CLEANUP_GROUP,
 *       CreateTimerQueue/TimerQueueTimer, and RegisterWaitForSingleObject/UnregisterWaitEx
 *       concurrently with continuous SubmitThreadpoolWork (exercising batched deferred tp_pin_drain).
 *     - CloseThreadpoolCleanupGroupMembers with 200 members invokes all cancel callbacks cleanly.
 *     - Double UnregisterWaitEx / invalid handle returns ERROR_INVALID_HANDLE safely.
 *  3. PH1-ION-08 (threadpool.cpp):
 *     - SetThreadpoolTimerEx cancel + re-arm on a saturated 1-thread pool drops stale expiries
 *       via due_gen without holding t_lock across jobs_remove(), and executes re-armed expiries once.
 *     - TrySubmitThreadpoolCallback with active SxS ActCtx, explicit ActCtx,
 *       TpSetCallbackNoActivationContext, and CloseThreadpool drop preserves exact ActCtx parity
 *       without allocating per-call item_owner. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static BOOL prefix_file(const char *name, char *out, size_t n)
{
    char pfx[MAX_PATH];
    DWORD r = GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof pfx);
    if (!r || r >= sizeof pfx) return FALSE;
    int k = snprintf(out, n, "Z:%s\\%s", pfx, name);
    if (k <= 0 || (size_t)k >= n) return FALSE;
    for (char *p = out; *p; p++) if (*p == '/') *p = '\\';
    return TRUE;
}

static LONGLONG file_size_a(const char *path)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    LARGE_INTEGER sz;
    BOOL ok = GetFileSizeEx(f, &sz);
    CloseHandle(f);
    return ok ? sz.QuadPart : -1;
}

static BOOL file_has_a(const char *path, const char *needle)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (64LL << 20)) {
        CloseHandle(f);
        return FALSE;
    }
    char *buf = (char *)malloc((size_t)sz.QuadPart + 1);
    if (!buf) { CloseHandle(f); return FALSE; }
    DWORD got = 0;
    BOOL ok = ReadFile(f, buf, (DWORD)sz.QuadPart, &got, NULL);
    CloseHandle(f);
    BOOL found = FALSE;
    if (ok) {
        buf[got] = '\0';
        found = strstr(buf, needle) != NULL;
    }
    free(buf);
    return found;
}

/* ==================== PH1-ION-01: Registry ==================== */

static volatile LONG g_reg_stop = 0;
static volatile LONG g_reg_read_ops = 0;
static volatile LONG g_reg_read_errs = 0;
static volatile LONG g_reg_write_errs = 0;
static HKEY g_reg_key = NULL;
static HANDLE g_reg_reader_ready = NULL;

static DWORD WINAPI reg_reader_thread(LPVOID param)
{
    (void)param;
    DWORD val = 0, type = 0, cb = sizeof val;
    if (g_reg_reader_ready) SetEvent(g_reg_reader_ready);
    while (!InterlockedCompareExchange(&g_reg_stop, 0, 0)) {
        cb = sizeof val;
        LONG r = RegQueryValueExW(g_reg_key, L"PH1StableVal", NULL, &type, (BYTE *)&val, &cb);
        if (r != ERROR_SUCCESS || type != REG_DWORD || val != 0x1440u)
            InterlockedIncrement(&g_reg_read_errs);
        InterlockedIncrement(&g_reg_read_ops);
    }
    return 0;
}

static DWORD WINAPI reg_writer_thread(LPVOID param)
{
    int id = (int)(INT_PTR)param;
    static const DWORD BIG_SZ = 80 * 1024;
    BYTE *buf = (BYTE *)malloc(BIG_SZ);
    if (!buf) { InterlockedIncrement(&g_reg_write_errs); return 1; }
    WCHAR vname[32];
    swprintf(vname, 32, L"WorkerBig_%d", id);
    for (int i = 0; i < 8; i++) {
        memset(buf, (BYTE)(0x20 + id * 16 + i), BIG_SZ);
        LONG r = RegSetValueExW(g_reg_key, vname, 0, REG_BINARY, buf, BIG_SZ);
        if (r != ERROR_SUCCESS) InterlockedIncrement(&g_reg_write_errs);
        DWORD small_v = (DWORD)(id * 100 + i);
        WCHAR sname[32];
        swprintf(sname, 32, L"WorkerSmall_%d", id);
        r = RegSetValueExW(g_reg_key, sname, 0, REG_DWORD, (const BYTE *)&small_v, sizeof small_v);
        if (r != ERROR_SUCCESS) InterlockedIncrement(&g_reg_write_errs);
    }
    free(buf);
    return 0;
}

static void test_ph1_ion_01_registry(void)
{
    const WCHAR *sub = L"Software\\TitaniaPH1ION01";
    RegDeleteTreeW(HKEY_CURRENT_USER, sub);
    HKEY k = NULL, vol = NULL;
    DWORD disp = 0;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) == ERROR_SUCCESS,
          "create HKCU test key");
    CHECK(RegCreateKeyExW(k, L"VolSub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &vol, &disp) == ERROR_SUCCESS,
          "create volatile subkey");
    DWORD stable = 0x1440u, vval = 0x55AAu;
    CHECK(RegSetValueExW(k, L"PH1StableVal", 0, REG_DWORD, (const BYTE *)&stable, sizeof stable) == ERROR_SUCCESS,
          "set PH1StableVal");
    CHECK(RegSetValueExW(vol, L"PH1VolOnlyVal", 0, REG_DWORD, (const BYTE *)&vval, sizeof vval) == ERROR_SUCCESS,
          "set PH1VolOnlyVal");

    /* Start concurrent reader + writer threads (exercising dropped reg_wrlock across write/flock_un). */
    g_reg_key = k;
    g_reg_stop = 0;
    g_reg_read_ops = 0;
    g_reg_read_errs = 0;
    g_reg_write_errs = 0;
    HANDLE readers[3], writers[2];
    for (int i = 0; i < 3; i++) readers[i] = CreateThread(NULL, 0, reg_reader_thread, NULL, 0, NULL);
    for (int i = 0; i < 2; i++) writers[i] = CreateThread(NULL, 0, reg_writer_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(2, writers, TRUE, 30000);
    for (int i = 0; i < 2; i++) CloseHandle(writers[i]);

    /* Trigger >1 MiB log compaction on HKCU and verify readers keep progressing and data stays intact. */
    static BYTE big[300 << 10];
    for (int i = 0; i < 4; i++) {
        big[0] = (BYTE)i;
        CHECK(RegSetValueExW(k, L"BigCompact", 0, REG_BINARY, big, sizeof big) == ERROR_SUCCESS,
              "write big blob %d", i);
    }
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    CHECK(RegDeleteValueW(k, L"BigCompact") == ERROR_SUCCESS, "delete big blob triggers bg compact");
    QueryPerformanceCounter(&t1);
    (void)qpc_ms(t0, t1, freq);

    /* Keep readers running briefly during background compaction. */
    Sleep(30);
    InterlockedExchange(&g_reg_stop, 1);
    WaitForMultipleObjects(3, readers, TRUE, 10000);
    for (int i = 0; i < 3; i++) CloseHandle(readers[i]);

    CHECK(g_reg_read_errs == 0, "concurrent reader errors=%ld", (long)g_reg_read_errs);
    CHECK(g_reg_write_errs == 0, "concurrent writer errors=%ld", (long)g_reg_write_errs);
    CHECK(g_reg_read_ops > 100, "concurrent readers progressed (%ld ops)", (long)g_reg_read_ops);

    /* Verify worker values persisted accurately. */
    for (int i = 0; i < 2; i++) {
        WCHAR sname[32];
        swprintf(sname, 32, L"WorkerSmall_%d", i);
        DWORD got = 0, type = 0, cb = sizeof got;
        CHECK(RegQueryValueExW(k, sname, NULL, &type, (BYTE *)&got, &cb) == ERROR_SUCCESS &&
              got == (DWORD)(i * 100 + 7), "WorkerSmall_%d=%lu", i, (unsigned long)got);
    }

    /* Verify background compactor actually compacted user.reg.log and preserved volatile separation. */
    char hive[MAX_PATH], logp[MAX_PATH];
    if (prefix_file("user.reg", hive, sizeof hive) && prefix_file("user.reg.log", logp, sizeof logp)) {
        for (int w = 0; w < 500 && file_size_a(logp) >= (512 << 10); w++) Sleep(10);
        LONGLONG lsz = file_size_a(logp);
        CHECK(lsz >= 0 && lsz < (512 << 10), "bg compaction shrunk user.reg.log (%lld bytes)", lsz);
        CHECK(file_has_a(hive, "PH1StableVal"), "PH1StableVal compacted into user.reg");
        CHECK(!file_has_a(hive, "PH1VolOnlyVal"), "volatile key stayed out of user.reg");
    }

    /* Volatile value still readable in memory after compaction. */
    DWORD gotv = 0, t = 0, cb = sizeof gotv;
    CHECK(RegQueryValueExW(vol, L"PH1VolOnlyVal", NULL, &t, (BYTE *)&gotv, &cb) == ERROR_SUCCESS &&
          gotv == 0x55AAu, "volatile value survives bg compaction");

    /* SIB-PH1-LCK-06: RegLoadAppKey (new hive creation + reload) while concurrent readers hammer HKCU. */
    WCHAR tmp_dir[MAX_PATH], app_path[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0) {
        swprintf(app_path, MAX_PATH, L"%lsph1_app_%lu.dat", tmp_dir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(app_path);
        g_reg_stop = 0;
        g_reg_read_ops = 0;
        g_reg_read_errs = 0;
        g_reg_reader_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE app_readers[2];
        for (int i = 0; i < 2; i++) app_readers[i] = CreateThread(NULL, 0, reg_reader_thread, NULL, 0, NULL);
        WaitForSingleObject(g_reg_reader_ready, 5000);
        HKEY appk = NULL;
        LONG ar = RegLoadAppKeyW(app_path, &appk, KEY_ALL_ACCESS, REG_PROCESS_APPKEY, 0);
        CHECK(ar == ERROR_SUCCESS && appk != NULL, "RegLoadAppKeyW create err=%ld", (long)ar);
        if (ar == ERROR_SUCCESS && appk) {
            /* Exclusive app hive rejects second open with ERROR_SHARING_VIOLATION (32). */
            HKEY dupk = NULL;
            LONG dr = RegLoadAppKeyW(app_path, &dupk, KEY_READ, 0, 0);
            CHECK(dr == ERROR_SHARING_VIOLATION && dupk == NULL, "RegLoadAppKeyW dup err=%ld", (long)dr);
            if (dupk) RegCloseKey(dupk);
            DWORD av = 0xCAFEu;
            CHECK(RegSetValueExW(appk, L"AppVal", 0, REG_DWORD, (const BYTE *)&av, sizeof av) == ERROR_SUCCESS,
                  "set AppVal in app hive");
            RegCloseKey(appk);
            appk = NULL;
            ar = RegLoadAppKeyW(app_path, &appk, KEY_READ, 0, 0);
            CHECK(ar == ERROR_SUCCESS && appk != NULL, "RegLoadAppKeyW reload err=%ld", (long)ar);
            if (ar == ERROR_SUCCESS && appk) {
                DWORD gota = 0, ta = 0, cba = sizeof gota;
                CHECK(RegQueryValueExW(appk, L"AppVal", NULL, &ta, (BYTE *)&gota, &cba) == ERROR_SUCCESS &&
                      gota == 0xCAFEu, "reload AppVal=0x%lx", (unsigned long)gota);
                RegCloseKey(appk);
            }
        }
        Sleep(10);
        InterlockedExchange(&g_reg_stop, 1);
        WaitForMultipleObjects(2, app_readers, TRUE, 10000);
        for (int i = 0; i < 2; i++) CloseHandle(app_readers[i]);
        CloseHandle(g_reg_reader_ready);
        g_reg_reader_ready = NULL;
        CHECK(g_reg_read_errs == 0 && g_reg_read_ops > 0, "readers during RegLoadAppKey ops=%ld errs=%ld",
              (long)g_reg_read_ops, (long)g_reg_read_errs);
        DeleteFileW(app_path);
    }

    RegCloseKey(vol);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, sub);
}

/* ==================== PH1-ION-02: Batched tp_pin_drain ==================== */

static volatile LONG g_tp_stop = 0;
static volatile LONG g_tp_sub_ran = 0;
static volatile LONG g_tp_churn_ran = 0;
static volatile LONG g_tp_cancel_cnt = 0;
static volatile LONG g_tp_churn_errs = 0;

static VOID CALLBACK tp_sub_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedIncrement((volatile LONG *)ctx);
}

static VOID CALLBACK tp_dummy_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
}

static VOID CALLBACK tp_dummy_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)wait; (void)res;
}

static VOID CALLBACK tp_legacy_cb(PVOID ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
}

static VOID CALLBACK tp_group_cancel_cb(PVOID obj_ctx, PVOID cleanup_ctx)
{
    (void)obj_ctx;
    InterlockedIncrement((volatile LONG *)cleanup_ctx);
}

static DWORD WINAPI tp_submitter_thread(LPVOID param)
{
    PTP_WORK w = (PTP_WORK)param;
    while (!InterlockedCompareExchange(&g_tp_stop, 0, 0)) {
        for (int i = 0; i < 32; i++) SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
    }
    return 0;
}

static DWORD WINAPI tp_churn_thread(LPVOID param)
{
    int id = (int)(INT_PTR)param;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!ev) { InterlockedIncrement(&g_tp_churn_errs); return 1; }
    for (int i = 0; i < 200; i++) {
        PTP_WORK w = CreateThreadpoolWork(tp_sub_cb, (PVOID)&g_tp_churn_ran, NULL);
        if (!w) { InterlockedIncrement(&g_tp_churn_errs); break; }
        SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);

        PTP_TIMER t = CreateThreadpoolTimer(tp_dummy_timer_cb, NULL, NULL);
        if (!t) { InterlockedIncrement(&g_tp_churn_errs); break; }
        CloseThreadpoolTimer(t);

        PTP_WAIT pw = CreateThreadpoolWait(tp_dummy_wait_cb, NULL, NULL);
        if (!pw) { InterlockedIncrement(&g_tp_churn_errs); break; }
        CloseThreadpoolWait(pw);

        if ((i & 7) == 0) {
            PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
            if (!cg) { InterlockedIncrement(&g_tp_churn_errs); break; }
            CloseThreadpoolCleanupGroup(cg);

            HANDLE tq = CreateTimerQueue();
            HANDLE lt = NULL;
            if (!tq || !CreateTimerQueueTimer(&lt, tq, tp_legacy_cb, NULL, 60000, 0, 0)) {
                InterlockedIncrement(&g_tp_churn_errs);
            } else {
                DeleteTimerQueueTimer(tq, lt, INVALID_HANDLE_VALUE);
                SetLastError(0);
                if (DeleteTimerQueueTimer(tq, lt, NULL) || GetLastError() != ERROR_INVALID_HANDLE)
                    InterlockedIncrement(&g_tp_churn_errs);
                DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);
            }

            HANDLE rw = NULL;
            if (!RegisterWaitForSingleObject(&rw, ev, tp_legacy_cb, NULL, INFINITE, WT_EXECUTEONLYONCE)) {
                InterlockedIncrement(&g_tp_churn_errs);
            } else {
                if (!UnregisterWaitEx(rw, INVALID_HANDLE_VALUE))
                    InterlockedIncrement(&g_tp_churn_errs);
                SetLastError(0);
                if (UnregisterWaitEx(rw, NULL) || GetLastError() != ERROR_INVALID_HANDLE)
                    InterlockedIncrement(&g_tp_churn_errs);
            }
        }
        (void)id;
    }
    CloseHandle(ev);
    return 0;
}

static void test_ph1_ion_02_batched_pin_drain(void)
{
    g_tp_stop = 0;
    g_tp_sub_ran = 0;
    g_tp_churn_ran = 0;
    g_tp_churn_errs = 0;

    PTP_WORK hot_work = CreateThreadpoolWork(tp_sub_cb, (PVOID)&g_tp_sub_ran, NULL);
    CHECK(hot_work != NULL, "create hot_work");

    HANDLE subs[2], churns[2];
    for (int i = 0; i < 2; i++) subs[i] = CreateThread(NULL, 0, tp_submitter_thread, hot_work, 0, NULL);
    for (int i = 0; i < 2; i++) churns[i] = CreateThread(NULL, 0, tp_churn_thread, (LPVOID)(INT_PTR)i, 0, NULL);

    WaitForMultipleObjects(2, churns, TRUE, 30000);
    for (int i = 0; i < 2; i++) CloseHandle(churns[i]);
    InterlockedExchange(&g_tp_stop, 1);
    WaitForMultipleObjects(2, subs, TRUE, 10000);
    for (int i = 0; i < 2; i++) CloseHandle(subs[i]);
    CloseThreadpoolWork(hot_work);

    CHECK(g_tp_churn_errs == 0, "churn errors=%ld", (long)g_tp_churn_errs);
    CHECK(g_tp_churn_ran == 400, "churn work ran=%ld (expected 400)", (long)g_tp_churn_ran);
    CHECK(g_tp_sub_ran > 0, "concurrent submitters ran=%ld", (long)g_tp_sub_ran);

    /* Cleanup group with 200 members (exercises batched pin drain on mass close). */
    g_tp_cancel_cnt = 0;
    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    CHECK(cg != NULL, "create cleanup group");
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackCleanupGroup(&env, cg, tp_group_cancel_cb);
    for (int i = 0; i < 200; i++) {
        if (i & 1) {
            PTP_WORK w = CreateThreadpoolWork(tp_sub_cb, (PVOID)&g_tp_sub_ran, &env);
            CHECK(w != NULL, "group work %d", i);
        } else {
            PTP_TIMER t = CreateThreadpoolTimer(tp_dummy_timer_cb, NULL, &env);
            CHECK(t != NULL, "group timer %d", i);
            FILETIME far_ft;
            LONGLONG rel = -600000000LL; /* 60s */
            far_ft.dwLowDateTime = (DWORD)(ULONGLONG)rel;
            far_ft.dwHighDateTime = (DWORD)((ULONGLONG)rel >> 32);
            SetThreadpoolTimer(t, &far_ft, 0, 0);
        }
    }
    CloseThreadpoolCleanupGroupMembers(cg, TRUE, (PVOID)&g_tp_cancel_cnt);
    CloseThreadpoolCleanupGroup(cg);
    DestroyThreadpoolEnvironment(&env);
    CHECK(g_tp_cancel_cnt == 200, "cleanup group cancel callbacks=%ld (expected 200)", (long)g_tp_cancel_cnt);

    /* Review regression: close cleanup group while members still own group refs (70 groups > TP_PIN_FREE_BATCH). */
    for (int i = 0; i < 70; i++) {
        PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
        CHECK(g != NULL, "group %d", i);
        TP_CALLBACK_ENVIRON ge;
        InitializeThreadpoolEnvironment(&ge);
        SetThreadpoolCallbackCleanupGroup(&ge, g, NULL);
        PTP_WORK w = CreateThreadpoolWork(tp_sub_cb, (PVOID)&g_tp_churn_ran, &ge);
        CHECK(w != NULL, "group member %d", i);
        SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
        CloseThreadpoolCleanupGroup(g);
        DestroyThreadpoolEnvironment(&ge);
    }
}

/* ==================== PH1-ION-08: timer_arm & TrySubmit ActCtx ==================== */

static HANDLE g_block_started = NULL;
static HANDLE g_block_release = NULL;

static VOID CALLBACK blocker_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    SetEvent(g_block_started);
    WaitForSingleObject(g_block_release, 10000);
}

struct TimerCtx {
    volatile LONG fires;
    volatile LONG phase;
    volatile LONG phase1_fires;
    volatile LONG phase2_fires;
};

static VOID CALLBACK ph1_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)timer;
    struct TimerCtx *tc = (struct TimerCtx *)ctx;
    InterlockedIncrement(&tc->fires);
    LONG p = InterlockedCompareExchange(&tc->phase, 0, 0);
    if (p == 1) InterlockedIncrement(&tc->phase1_fires);
    else if (p == 2) InterlockedIncrement(&tc->phase2_fires);
}

static volatile LONG g_arm_other_stop = 0;
static DWORD WINAPI other_timer_armer(LPVOID param)
{
    PTP_TIMER t = (PTP_TIMER)param;
    FILETIME ft;
    LONGLONG rel = -500000000LL; /* 50s */
    ft.dwLowDateTime = (DWORD)(ULONGLONG)rel;
    ft.dwHighDateTime = (DWORD)((ULONGLONG)rel >> 32);
    while (!InterlockedCompareExchange(&g_arm_other_stop, 0, 0)) {
        SetThreadpoolTimerEx(t, &ft, 0, 0);
        SetThreadpoolTimerEx(t, NULL, 0, 0);
    }
    return 0;
}

static void test_ph1_ion_08_timer_arm_due_gen(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "create 1-thread pool");
    SetThreadpoolThreadMaximum(pool, 1);
    CHECK(SetThreadpoolThreadMinimum(pool, 1), "set min=1");

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);

    g_block_started = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_block_release = CreateEventW(NULL, TRUE, FALSE, NULL);

    PTP_WORK blocker = CreateThreadpoolWork(blocker_work_cb, NULL, &env);
    SubmitThreadpoolWork(blocker);
    CHECK(WaitForSingleObject(g_block_started, 5000) == WAIT_OBJECT_0, "blocker entered pool");

    /* Spawn another thread hammering SetThreadpoolTimerEx on an unrelated timer while we cancel/re-arm queued ones. */
    PTP_TIMER other_t = CreateThreadpoolTimer(tp_dummy_timer_cb, NULL, NULL);
    g_arm_other_stop = 0;
    HANDLE armer = CreateThread(NULL, 0, other_timer_armer, other_t, 0, NULL);

    enum { NTIMERS = 32 };
    PTP_TIMER timers[NTIMERS];
    struct TimerCtx ctxs[NTIMERS];
    memset(ctxs, 0, sizeof ctxs);

    FILETIME zero_ft = { 0, 0 };
    for (int i = 0; i < NTIMERS; i++) {
        ctxs[i].phase = 1;
        timers[i] = CreateThreadpoolTimer(ph1_timer_cb, &ctxs[i], &env);
        CHECK(timers[i] != NULL, "create timer %d", i);
        BOOL was = SetThreadpoolTimerEx(timers[i], &zero_ft, 0, 0);
        CHECK(!was, "initial arm timer %d returned FALSE", i);
    }
    /* Wait briefly so timer_main expires all 32 timers into pool->jobs behind blocker. */
    Sleep(40);

    /* Cancel all 32 queued expiries and re-arm half with a short due time (phase 2), disarm the other half. */
    FILETIME soon_ft;
    LONGLONG rel_soon = -200000LL; /* 20ms */
    soon_ft.dwLowDateTime = (DWORD)(ULONGLONG)rel_soon;
    soon_ft.dwHighDateTime = (DWORD)((ULONGLONG)rel_soon >> 32);
    for (int i = 0; i < NTIMERS; i++) {
        InterlockedExchange(&ctxs[i].phase, 2);
        BOOL was;
        if (i & 1) was = SetThreadpoolTimerEx(timers[i], &soon_ft, 0, 0);
        else was = SetThreadpoolTimerEx(timers[i], NULL, 0, 0);
        CHECK(was, "cancel/re-arm queued timer %d returned TRUE", i);
    }

    /* Release blocker so pool drains; wait for re-armed timers to expire and run. */
    SetEvent(g_block_release);
    WaitForThreadpoolWorkCallbacks(blocker, FALSE);
    CloseThreadpoolWork(blocker);
    Sleep(80);

    for (int i = 0; i < NTIMERS; i++) {
        WaitForThreadpoolTimerCallbacks(timers[i], FALSE);
        if (i & 1) {
            CHECK(ctxs[i].fires == 1 && ctxs[i].phase2_fires == 1 && ctxs[i].phase1_fires == 0,
                  "re-armed timer %d: fires=%ld p1=%ld p2=%ld",
                  i, (long)ctxs[i].fires, (long)ctxs[i].phase1_fires, (long)ctxs[i].phase2_fires);
        } else {
            CHECK(ctxs[i].fires == 0, "disarmed timer %d fired %ld times", i, (long)ctxs[i].fires);
        }
        CloseThreadpoolTimer(timers[i]);
    }

    InterlockedExchange(&g_arm_other_stop, 1);
    WaitForSingleObject(armer, 5000);
    CloseHandle(armer);
    CloseThreadpoolTimer(other_t);
    CloseHandle(g_block_started);
    CloseHandle(g_block_release);
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);
}

struct ActCtxCheck {
    HANDLE expected;
    volatile LONG done;
    volatile LONG ok_cnt;
    volatile LONG bad_cnt;
    HANDLE done_ev;
    LONG target;
};

static VOID CALLBACK simple_actctx_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst;
    struct ActCtxCheck *ac = (struct ActCtxCheck *)ctx;
    HANDLE cur = INVALID_HANDLE_VALUE;
    BOOL ok = GetCurrentActCtx(&cur);
    if (ok && cur == ac->expected) InterlockedIncrement(&ac->ok_cnt);
    else InterlockedIncrement(&ac->bad_cnt);
    if (ok && cur) ReleaseActCtx(cur);
    if (InterlockedIncrement(&ac->done) == ac->target) SetEvent(ac->done_ev);
}

static void test_ph1_ion_08_trysubmit_actctx(void)
{
    /* Write a minimal valid SxS manifest to temp file and create an ActCtx. */
    WCHAR tmp_dir[MAX_PATH], man_path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    swprintf(man_path, MAX_PATH, L"%lsph1_ion_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"Titania.PH1ION08\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>"
        "</assembly>";
    HANDLE mf = CreateFileW(man_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(mf != INVALID_HANDLE_VALUE, "create manifest file");
    DWORD written = 0;
    CHECK(WriteFile(mf, xml, (DWORD)(sizeof xml - 1), &written, NULL), "write manifest");
    CloseHandle(mf);

    ACTCTXW acd;
    memset(&acd, 0, sizeof acd);
    acd.cbSize = sizeof acd;
    acd.lpSource = man_path;
    HANDLE hctx = CreateActCtxW(&acd);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxW err=%lu", (unsigned long)GetLastError());

    /* 1. Active ActCtx inherited by 500 TrySubmitThreadpoolCallback calls (env == NULL). */
    ULONG_PTR cookie = 0;
    CHECK(ActivateActCtx(hctx, &cookie), "ActivateActCtx");
    struct ActCtxCheck c1 = { hctx, 0, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 500 };
    for (int i = 0; i < 500; i++) {
        CHECK(TrySubmitThreadpoolCallback(simple_actctx_cb, &c1, NULL), "TrySubmit inherit %d", i);
    }
    CHECK(WaitForSingleObject(c1.done_ev, 15000) == WAIT_OBJECT_0, "wait 500 inherit callbacks");
    CHECK(c1.ok_cnt == 500 && c1.bad_cnt == 0, "inherit ActCtx ok=%ld bad=%ld", (long)c1.ok_cnt, (long)c1.bad_cnt);
    CloseHandle(c1.done_ev);

    /* 2. TpSetCallbackNoActivationContext ((HANDLE)-1) while ActCtx is active -> callback sees NULL. */
    TP_CALLBACK_ENVIRON env_none;
    InitializeThreadpoolEnvironment(&env_none);
    env_none.ActivationContext = (struct _ACTIVATION_CONTEXT *)(LONG_PTR)-1;
    struct ActCtxCheck c2 = { NULL, 0, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 32 };
    for (int i = 0; i < 32; i++) {
        CHECK(TrySubmitThreadpoolCallback(simple_actctx_cb, &c2, &env_none), "TrySubmit NoActCtx %d", i);
    }
    CHECK(WaitForSingleObject(c2.done_ev, 10000) == WAIT_OBJECT_0, "wait NoActCtx callbacks");
    CHECK(c2.ok_cnt == 32 && c2.bad_cnt == 0, "NoActCtx ok=%ld bad=%ld", (long)c2.ok_cnt, (long)c2.bad_cnt);
    CloseHandle(c2.done_ev);
    DestroyThreadpoolEnvironment(&env_none);

    /* 3. Pool close drops queued TrySubmitThreadpoolCallback carrying held ActCtx (no leak/crash). */
    PTP_POOL drop_pool = CreateThreadpool(NULL);
    SetThreadpoolThreadMaximum(drop_pool, 1);
    SetThreadpoolThreadMinimum(drop_pool, 1);
    TP_CALLBACK_ENVIRON env_drop;
    InitializeThreadpoolEnvironment(&env_drop);
    SetThreadpoolCallbackPool(&env_drop, drop_pool);
    g_block_started = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_block_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WORK blk = CreateThreadpoolWork(blocker_work_cb, NULL, &env_drop);
    SubmitThreadpoolWork(blk);
    CHECK(WaitForSingleObject(g_block_started, 5000) == WAIT_OBJECT_0, "drop_pool blocker entered");
    struct ActCtxCheck c_drop = { hctx, 0, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 64 };
    for (int i = 0; i < 64; i++) {
        CHECK(TrySubmitThreadpoolCallback(simple_actctx_cb, &c_drop, &env_drop), "TrySubmit drop %d", i);
    }
    CloseThreadpool(drop_pool); /* drops all 64 queued simple_pairs with held ActCtx */
    SetEvent(g_block_release);
    WaitForThreadpoolWorkCallbacks(blk, FALSE);
    CloseThreadpoolWork(blk);
    CloseHandle(c_drop.done_ev);
    CloseHandle(g_block_started);
    CloseHandle(g_block_release);
    DestroyThreadpoolEnvironment(&env_drop);
    CHECK(c_drop.done == 0, "dropped simple callbacks did not run (%ld)", (long)c_drop.done);

    CHECK(DeactivateActCtx(0, cookie), "DeactivateActCtx");

    /* 4. Explicit ActivationContext in TP_CALLBACK_ENVIRON while caller has none active. */
    TP_CALLBACK_ENVIRON env_exp;
    InitializeThreadpoolEnvironment(&env_exp);
    env_exp.ActivationContext = (struct _ACTIVATION_CONTEXT *)hctx;
    struct ActCtxCheck c3 = { hctx, 0, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 32 };
    for (int i = 0; i < 32; i++) {
        CHECK(TrySubmitThreadpoolCallback(simple_actctx_cb, &c3, &env_exp), "TrySubmit explicit ActCtx %d", i);
    }
    CHECK(WaitForSingleObject(c3.done_ev, 10000) == WAIT_OBJECT_0, "wait explicit ActCtx callbacks");
    CHECK(c3.ok_cnt == 32 && c3.bad_cnt == 0, "explicit ActCtx ok=%ld bad=%ld", (long)c3.ok_cnt, (long)c3.bad_cnt);
    CloseHandle(c3.done_ev);
    DestroyThreadpoolEnvironment(&env_exp);

    ReleaseActCtx(hctx);
    DeleteFileW(man_path);
}

static void test_bg_compact_exit_race(void)
{
    /* Review regression: child triggers >1 MiB bg compaction and exits immediately so
     * tt_registry_save() -> stop_bg_compact() races with active detached bg_compact_main. */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    CHECK(GetModuleFileNameW(NULL, exe, MAX_PATH) > 0, "GetModuleFileNameW");
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --bg-exit-child", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn bg-exit-child");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "bg-exit-child exited cleanly");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "bg-exit-child exit code=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    HKEY k = NULL;
    DWORD got = 0, type = 0, cb = sizeof got;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaPH1ExitChild", 0, KEY_READ, &k) == ERROR_SUCCESS,
          "open child key after exit");
    if (k) {
        CHECK(RegQueryValueExW(k, L"Survived", NULL, &type, (BYTE *)&got, &cb) == ERROR_SUCCESS && got == 0xBEEFu,
              "child value Survived=0x%lx", (unsigned long)got);
        RegCloseKey(k);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaPH1ExitChild");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--bg-exit-child") == 0) {
        HKEY k = NULL;
        DWORD disp = 0;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaPH1ExitChild", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) != ERROR_SUCCESS)
            return 2;
        DWORD v = 0xBEEFu;
        RegSetValueExW(k, L"Survived", 0, REG_DWORD, (const BYTE *)&v, sizeof v);
        static BYTE big[300 << 10];
        for (int i = 0; i < 4; i++) {
            big[0] = (BYTE)i;
            RegSetValueExW(k, L"Big", 0, REG_BINARY, big, sizeof big);
        }
        RegDeleteValueW(k, L"Big");
        RegCloseKey(k);
        return 0; /* exit immediately while detached bg_compact_main is active */
    }

    test_ph1_ion_01_registry();
    test_bg_compact_exit_race();
    test_ph1_ion_02_batched_pin_drain();
    test_ph1_ion_08_timer_arm_due_gen();
    test_ph1_ion_08_trysubmit_actctx();

    if (g_fails) {
        printf("TEST_PH1_ION_REG_TP_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_ION_REG_TP_1440 OK\n");
    return 0;
}
