/* avrt: MMCSS thread characteristics on Linux scheduling (src/avrt.cpp).
 *
 *   avrt.exe          the Windows-facing behaviour (handles, task names and indexes, error codes) and
 *                     the Linux scheduling it gives, as far as this process's limits allow: realtime
 *                     with RLIMIT_RTPRIO, nice with RLIMIT_NICE, otherwise the thread stays as it was.
 *                     Run without a reachable rtkit/portal (tests/run_tests.sh points both buses away).
 *   avrt.exe rtkit    against tests/fake_rtkit.py rtkit (TITANIA_TEST_RTKIT_LOG names its log), with
 *                     RLIMIT_RTPRIO = RLIMIT_NICE = 0: what Titania asks rtkit for.
 *   avrt.exe portal   the same against the fake Realtime portal (no system bus).
 *   avrt.exe refuse   rtkit refuses realtime: Titania falls back to MakeThreadHighPriority.
 *   avrt.exe xcpu     needs RLIMIT_RTPRIO > 0: a realtime thread that never sleeps is demoted by
 *                     Titania's SIGXCPU handler instead of the process being killed.
 * The thread's Linux state is read from /proc/self/task/<tid>/stat (Titania thread IDs are Linux TIDs). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <avrt.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int read_text(const char *unix_path, char *buf, int size)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s", unix_path);
    for (char *c = p; *c; c++) if (*c == '/') *c = '\\';
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    DWORD got, total = 0;
    while (total < (DWORD)size - 1 && ReadFile(f, buf + total, size - 1 - total, &got, NULL) && got) total += got;
    CloseHandle(f);
    buf[total] = 0;
    return (int)total;
}

/* policy (0 other, 1 fifo, 2 rr, 3 batch, 5 idle), realtime priority, nice of a thread */
struct sched { int policy, rtprio, nice; };
static struct sched thread_sched(DWORD tid)
{
    struct sched s = { -1, -1, 99 };
    char path[64], buf[1024];
    snprintf(path, sizeof path, "/proc/self/task/%lu/stat", tid);
    if (read_text(path, buf, sizeof buf) <= 0) return s;
    char *p = strrchr(buf, ')');
    if (!p) return s;
    /* fields from 3 (state) on; nice is 19, rt_priority 40, policy 41 */
    int field = 2;
    for (char *t = strtok(p + 1, " "); t; t = strtok(NULL, " ")) {
        field++;
        if (field == 19) s.nice = atoi(t);
        if (field == 40) s.rtprio = atoi(t);
        if (field == 41) { s.policy = atoi(t); break; }
    }
    return s;
}
static struct sched my_sched(void) { return thread_sched(GetCurrentThreadId()); }

/* soft limits from /proc/self/limits: -1 = unlimited */
static long long limit_of(const char *name, int hard)
{
    char buf[4096];
    if (read_text("/proc/self/limits", buf, sizeof buf) <= 0) return 0;
    char *l = strstr(buf, name);
    if (!l) return 0;
    l += strlen(name);
    char a[32], b[32];
    if (sscanf(l, "%31s %31s", a, b) != 2) return 0;
    const char *v = hard ? b : a;
    return !strcmp(v, "unlimited") ? -1 : atoll(v);
}

static int rt_allowed(void) { long long l = limit_of("Max realtime priority", 0); return l != 0; }
static int rt_cap(void) { long long l = limit_of("Max realtime priority", 0); return l < 0 || l > 83 ? 83 : (int)l; }
static int nice_floor(void) { long long l = limit_of("Max nice priority", 0); return l < 0 ? -20 : 20 - (int)l; }
/* the nice value Titania can reach for a wanted one, never above the thread's own */
static int expect_nice(int want, int base) { int f = nice_floor(); int n = want < f ? f : want; return n < base ? n : base; }

static const char *mode = "";
static char log_path[MAX_PATH];

static int log_has(const char *line)
{
    char buf[8192];
    if (read_text(log_path, buf, sizeof buf) < 0) return 0;
    return strstr(buf, line) != NULL;
}

/* ------------------------------------------------------------------ Windows-facing behaviour */

static void test_errors(void)
{
    DWORD idx = 0;
    HANDLE h;

    SetLastError(0xdeadbeef);
    h = AvSetMmThreadCharacteristicsW(NULL, &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
    SetLastError(0xdeadbeef);
    h = AvSetMmThreadCharacteristicsW(L"Audio", NULL);
    CHECK(!h && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    h = AvSetMmThreadCharacteristicsW(L"No Such Task", &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME && idx == 0);
    SetLastError(0xdeadbeef);
    h = AvSetMmThreadCharacteristicsW(L"", &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
    /* a name, never a registry path below Tasks */
    SetLastError(0xdeadbeef);
    h = AvSetMmThreadCharacteristicsW(L"Audio\\..\\Games", &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
    SetLastError(0xdeadbeef);
    h = AvSetMmThreadCharacteristicsA(NULL, &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
    SetLastError(0xdeadbeef);
    h = AvSetMmThreadCharacteristicsA("Nope", &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
    /* an index never handed out for the task */
    idx = 12345;
    SetLastError(0xdeadbeef);
    h = AvSetMmThreadCharacteristicsW(L"Distribution", &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_INDEX && idx == 12345);

    SetLastError(0xdeadbeef);
    CHECK(!AvRevertMmThreadCharacteristics(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!AvRevertMmThreadCharacteristics((HANDLE)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!AvSetMmThreadPriority(NULL, AVRT_PRIORITY_HIGH) && GetLastError() == ERROR_INVALID_HANDLE);
    ULONG v = 77;
    SetLastError(0xdeadbeef);
    CHECK(!AvQuerySystemResponsiveness(NULL, &v) && GetLastError() == ERROR_INVALID_HANDLE && v == 77);

    idx = 0;
    SetLastError(0xdeadbeef);
    h = AvSetMmMaxThreadCharacteristicsW(L"Games", NULL, &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
    SetLastError(0xdeadbeef);
    h = AvSetMmMaxThreadCharacteristicsW(NULL, L"Games", &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
    SetLastError(0xdeadbeef);
    h = AvSetMmMaxThreadCharacteristicsW(L"Games", L"Nope", &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
    SetLastError(0xdeadbeef);
    h = AvSetMmMaxThreadCharacteristicsW(L"Games", L"Audio", NULL);
    CHECK(!h && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    h = AvSetMmMaxThreadCharacteristicsA("Games", NULL, &idx);
    CHECK(!h && GetLastError() == ERROR_INVALID_TASK_NAME);
}

static void test_handles(void)
{
    struct sched before = my_sched();
    CHECK(before.policy >= 0);
    DWORD idx = 0, idx2 = 0;
    HANDLE h = AvSetMmThreadCharacteristicsW(L"pro AUDIO", &idx);   /* names are case-insensitive */
    CHECK(h != NULL && idx >= 1);
    HANDLE h2 = AvSetMmThreadCharacteristicsW(L"Pro Audio", &idx2);
    CHECK(h2 != NULL && h2 != h && idx2 == idx + 1);
    /* an index handed out before is accepted again and kept */
    DWORD again = idx;
    HANDLE h3 = AvSetMmThreadCharacteristicsA("Pro Audio", &again);
    CHECK(h3 != NULL && again == idx);

    ULONG v = 0;
    CHECK(AvQuerySystemResponsiveness(h, &v) && v == 20);
    SetLastError(0xdeadbeef);
    CHECK(!AvQuerySystemResponsiveness(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    SetLastError(0xdeadbeef);
    CHECK(!AvSetMmThreadPriority(h, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!AvSetMmThreadPriority(h, -3) && GetLastError() == ERROR_INVALID_PARAMETER);
    for (int p = AVRT_PRIORITY_VERYLOW; p <= AVRT_PRIORITY_CRITICAL; p++) CHECK(AvSetMmThreadPriority(h, (AVRT_PRIORITY)p));

    CHECK(AvRevertMmThreadCharacteristics(h3));
    CHECK(AvRevertMmThreadCharacteristics(h2));
    CHECK(AvRevertMmThreadCharacteristics(h));
    /* a reverted handle is gone */
    SetLastError(0xdeadbeef);
    CHECK(!AvRevertMmThreadCharacteristics(h) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!AvSetMmThreadPriority(h, AVRT_PRIORITY_NORMAL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!AvQuerySystemResponsiveness(h, &v) && GetLastError() == ERROR_INVALID_HANDLE);
    struct sched after = my_sched();
    CHECK(after.policy == before.policy && after.rtprio == before.rtprio && after.nice == before.nice);
}

static void test_responsiveness(void)
{
    HKEY k;
    /* MMCSS reads the 64-bit registry view, also for a 32-bit process (bug: a 32-bit process read its own
     * WOW6432Node copy, so changes to the service's key went unseen) */
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile", 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k));
    DWORD old = 0, size = sizeof old;
    CHECK(!RegQueryValueExW(k, L"SystemResponsiveness", NULL, NULL, (BYTE *)&old, &size) && old == 20);
    DWORD idx = 0;
    HANDLE h = AvSetMmThreadCharacteristicsW(L"Audio", &idx);
    CHECK(h != NULL);
    static const DWORD set[] = { 35, 5, 0, 100, 101, 10 }, want[] = { 30, 20, 20, 100, 20, 10 };
    for (int i = 0; i < 6; i++) {
        ULONG v = 0;
        RegSetValueExW(k, L"SystemResponsiveness", 0, REG_DWORD, (const BYTE *)&set[i], 4);
        CHECK(AvQuerySystemResponsiveness(h, &v) && v == want[i]);
    }
    RegSetValueExW(k, L"SystemResponsiveness", 0, REG_DWORD, (const BYTE *)&old, 4);
    RegCloseKey(k);
    CHECK(AvRevertMmThreadCharacteristics(h));
}

/* the task list is the registry's: a task added there works, a removed one is gone */
static void test_registry_tasks(void)
{
    HKEY k;
    const WCHAR *path = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Titania Test";
    DWORD idx = 0;
    /* a task in the 32-bit view only is no task: MMCSS reads the 64-bit one */
    CHECK(!RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &k, NULL));
    RegSetValueExW(k, L"Scheduling Category", 0, REG_SZ, (const BYTE *)L"High", 10);
    RegCloseKey(k);
    SetLastError(0xdeadbeef);
    CHECK(!AvSetMmThreadCharacteristicsW(L"Titania Test", &idx) && GetLastError() == ERROR_INVALID_TASK_NAME);
    CHECK(!RegDeleteKeyExW(HKEY_LOCAL_MACHINE, path, KEY_WOW64_32KEY, 0));
    CHECK(!RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k, NULL));
    RegSetValueExW(k, L"Scheduling Category", 0, REG_SZ, (const BYTE *)L"High", 10);
    DWORD prio = 4;
    RegSetValueExW(k, L"Priority", 0, REG_DWORD, (const BYTE *)&prio, 4);
    RegCloseKey(k);
    struct sched before = my_sched();
    idx = 0;
    HANDLE h = AvSetMmThreadCharacteristicsW(L"titania test", &idx);
    CHECK(h != NULL && idx == 1);
    if (!*mode && rt_allowed()) {   /* category High: realtime */
        struct sched s = my_sched();
        CHECK(s.policy == 2 && s.rtprio == rt_cap() - 2);
    }
    CHECK(AvRevertMmThreadCharacteristics(h));
    struct sched after = my_sched();
    CHECK(after.policy == before.policy && after.nice == before.nice);
    CHECK(!RegDeleteKeyExW(HKEY_LOCAL_MACHINE, path, KEY_WOW64_64KEY, 0));
    SetLastError(0xdeadbeef);
    CHECK(!AvSetMmThreadCharacteristicsW(L"Titania Test", &idx) && GetLastError() == ERROR_INVALID_TASK_NAME);
    /* the defaults Windows 10 ships */
    static const WCHAR *tasks[] = { L"Audio", L"Capture", L"Distribution", L"Games", L"Playback", L"Pro Audio", L"Window Manager", L"DisplayPostProcessing" };
    for (int i = 0; i < 8; i++) {
        WCHAR p[256];
        swprintf(p, 256, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\%ls", tasks[i]);
        WCHAR cat[16] = { 0 };
        DWORD size = sizeof cat - 2;
        CHECK(!RegGetValueW(HKEY_LOCAL_MACHINE, p, L"Scheduling Category", RRF_RT_REG_SZ, NULL, cat, &size));
        CHECK(!wcscmp(cat, i == 5 || i == 7 ? L"High" : L"Medium"));
    }
}

/* ------------------------------------------------------------------ Linux scheduling (local limits) */

static void test_local_scheduling(void)
{
    struct sched base = my_sched();
    DWORD idx = 0;
    /* Pro Audio: realtime (Windows priority 24 -> cap - 2), else nice -13 */
    HANDLE h = AvSetMmThreadCharacteristicsW(L"Pro Audio", &idx);
    CHECK(h != NULL);
    struct sched s = my_sched();
    if (rt_allowed()) CHECK(s.policy == 2 && s.rtprio == rt_cap() - 2);
    else CHECK(s.policy == base.policy && s.nice == expect_nice(-13, base.nice));
    CHECK(AvSetMmThreadPriority(h, AVRT_PRIORITY_CRITICAL));
    s = my_sched();
    if (rt_allowed()) CHECK(s.policy == 2 && s.rtprio == rt_cap());
    else CHECK(s.nice == expect_nice(-15, base.nice));
    /* lowering inside the category works without privileges */
    CHECK(AvSetMmThreadPriority(h, AVRT_PRIORITY_VERYLOW));
    s = my_sched();
    if (rt_allowed()) CHECK(s.policy == 2 && s.rtprio == rt_cap() - 3);   /* the bottom of category High (23) */
    else CHECK(s.nice == expect_nice(-12, base.nice));

    /* nested: Games (never realtime) inside Pro Audio, reverted in order */
    DWORD gi = 0;
    HANDLE g = AvSetMmThreadCharacteristicsW(L"Games", &gi);
    CHECK(g != NULL);
    s = my_sched();
    if (rt_allowed()) CHECK(s.policy == 2);   /* already more important than Games: kept */
    CHECK(AvRevertMmThreadCharacteristics(g));
    s = my_sched();
    if (rt_allowed()) CHECK(s.policy == 2 && s.rtprio == rt_cap() - 3);
    CHECK(AvRevertMmThreadCharacteristics(h));
    s = my_sched();
    CHECK(s.policy == base.policy && s.rtprio == base.rtprio && s.nice == base.nice);

    /* Games alone: a nice value, never realtime (Windows priority 17 -> nice -6) */
    gi = 0;
    g = AvSetMmThreadCharacteristicsW(L"Games", &gi);
    s = my_sched();
    CHECK(g && s.policy == base.policy && s.nice == expect_nice(-6, base.nice));
    CHECK(AvRevertMmThreadCharacteristics(g));
    CHECK(my_sched().nice == base.nice);

    /* Max of two: Pro Audio wins over Games */
    idx = 0;
    h = AvSetMmMaxThreadCharacteristicsA("Games", "Pro Audio", &idx);
    CHECK(h != NULL);
    s = my_sched();
    if (rt_allowed()) CHECK(s.policy == 2 && s.rtprio == rt_cap() - 2);
    else CHECK(s.nice == expect_nice(-13, base.nice));
    CHECK(AvRevertMmThreadCharacteristics(h));
    CHECK(my_sched().policy == base.policy);
}

/* handles work from any thread of the process; the thread they act on is the one that asked */
static HANDLE worker_handle;
static DWORD worker_tid;
static HANDLE worker_go, worker_done;
static DWORD WINAPI worker(void *p)
{
    (void)p;
    DWORD idx = 0;
    worker_tid = GetCurrentThreadId();
    worker_handle = AvSetMmThreadCharacteristicsW(L"Audio", &idx);
    SetEvent(worker_done);
    WaitForSingleObject(worker_go, INFINITE);
    return 0;
}
static void test_other_thread(void)
{
    worker_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    worker_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct sched mine = my_sched();
    HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    WaitForSingleObject(worker_done, 5000);
    CHECK(worker_handle != NULL);
    struct sched w = thread_sched(worker_tid);
    if (rt_allowed() && !*mode) CHECK(w.policy == 2 && w.rtprio == rt_cap() - 5);   /* Audio: Windows priority 21 */
    CHECK(AvSetMmThreadPriority(worker_handle, AVRT_PRIORITY_LOW));
    if (rt_allowed() && !*mode) CHECK(thread_sched(worker_tid).rtprio == rt_cap() - 6);
    struct sched m2 = my_sched();
    CHECK(m2.policy == mine.policy && m2.nice == mine.nice);   /* the caller is untouched */
    CHECK(AvRevertMmThreadCharacteristics(worker_handle));
    w = thread_sched(worker_tid);
    CHECK(w.policy == 0 || w.policy == mine.policy);
    SetEvent(worker_go);
    WaitForSingleObject(t, 5000);
    CloseHandle(t);
    CloseHandle(worker_go);
    CloseHandle(worker_done);
}

/* many threads at once: distinct handles and indexes, all reverted */
static volatile LONG conc_fail;
static DWORD WINAPI conc(void *p)
{
    (void)p;
    for (int i = 0; i < 40; i++) {
        DWORD idx = 0;
        HANDLE h = AvSetMmThreadCharacteristicsW(i & 1 ? L"Playback" : L"Capture", &idx);
        if (!h || !idx) InterlockedIncrement(&conc_fail);
        if (!AvSetMmThreadPriority(h, AVRT_PRIORITY_HIGH)) InterlockedIncrement(&conc_fail);
        if (!AvRevertMmThreadCharacteristics(h)) InterlockedIncrement(&conc_fail);
    }
    return 0;
}
static void test_concurrent(void)
{
    HANDLE t[8];
    for (int i = 0; i < 8; i++) t[i] = CreateThread(NULL, 0, conc, NULL, 0, NULL);
    WaitForMultipleObjects(8, t, TRUE, 60000);
    for (int i = 0; i < 8; i++) CloseHandle(t[i]);
    CHECK(conc_fail == 0);
    DWORD idx = 0;
    HANDLE h = AvSetMmThreadCharacteristicsW(L"Capture", &idx);
    CHECK(h && idx == 161);   /* 8 x 20 Capture indexes were handed out before */
    AvRevertMmThreadCharacteristics(h);
}

/* ------------------------------------------------------------------ against the fake rtkit/portal */

static void test_broker(void)
{
    DWORD tid = GetCurrentThreadId(), pid = GetCurrentProcessId();
    char line[128];
    struct sched base = my_sched();
    DWORD idx = 0;
    HANDLE h = AvSetMmThreadCharacteristicsW(L"Pro Audio", &idx);
    CHECK(h != NULL);
    if (!strcmp(mode, "refuse")) {
        /* realtime refused: MakeThreadHighPriority with Pro Audio's nice value */
        snprintf(line, sizeof line, "nice %lu %lu -13\n", pid, tid);
        CHECK(log_has("refused realtime"));
        CHECK(log_has(line));
    } else {
        /* rtkit's maximum is 20: Pro Audio = 18; RLIMIT_RTTIME hard 200 ms (rtkit's maximum), soft half */
        snprintf(line, sizeof line, "rt %lu %lu 18 100000 200000\n", pid, tid);
        CHECK(log_has(line));
        CHECK(limit_of("Max realtime timeout", 1) == 200000 && limit_of("Max realtime timeout", 0) == 100000);
        CHECK(AvSetMmThreadPriority(h, AVRT_PRIORITY_CRITICAL));
        snprintf(line, sizeof line, "rt %lu %lu 20 ", pid, tid);
        CHECK(log_has(line));
    }
    CHECK(AvRevertMmThreadCharacteristics(h));
    struct sched s = my_sched();
    CHECK(s.policy == base.policy && s.nice == base.nice);
    /* Games: a nice value through MakeThreadHighPriority, never realtime */
    idx = 0;
    h = AvSetMmThreadCharacteristicsW(L"Games", &idx);
    snprintf(line, sizeof line, "nice %lu %lu -6\n", pid, tid);
    CHECK(h && log_has(line));
    CHECK(AvRevertMmThreadCharacteristics(h));
    /* no request is refused for the wrong RLIMIT_RTTIME, thread or priority */
    CHECK(!log_has("refused rttime") && !log_has("refused thread") && !log_has("refused priority") && !log_has("refused pid"));
    if (!strcmp(mode, "portal")) CHECK(!log_has("refused"));
}

/* ------------------------------------------------------------------ RLIMIT_RTTIME runaway */

static volatile LONG spin_stop;
static DWORD WINAPI spinner(void *p)
{
    HANDLE *out = (HANDLE *)p;
    DWORD idx = 0;
    *out = AvSetMmThreadCharacteristicsW(L"Pro Audio", &idx);
    worker_tid = GetCurrentThreadId();
    while (!spin_stop) { }   /* never sleeps */
    return 0;
}
static void test_xcpu(void)
{
    HANDLE h = NULL;
    spin_stop = 0;
    HANDLE t = CreateThread(NULL, 0, spinner, &h, 0, NULL);
    Sleep(50);
    struct sched s = thread_sched(worker_tid);
    CHECK(s.policy == 2);
    /* past the soft limit (200 ms without RLIMIT_RTTIME hard limit), the handler demotes it */
    for (int i = 0; i < 100 && thread_sched(worker_tid).policy == 2; i++) Sleep(20);
    s = thread_sched(worker_tid);
    CHECK(s.policy == 0);
    spin_stop = 1;
    WaitForSingleObject(t, 5000);
    CloseHandle(t);
    CHECK(AvRevertMmThreadCharacteristics(h));
}


/* ---- thread ordering groups (AvRt*ThreadOrderingGroup*) ---- */
static const GUID test_group_id = { 0x5ad0c3a1, 0x1b2c, 0x4d5e, { 0x8f, 0x90, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc } };
static char order_log[64];
static volatile LONG order_n;
static GUID order_id;
static HANDLE order_joined;
static LONG order_late_ms;          /* > 0: the successor oversleeps after its first turn */
static volatile LONG order_late_err;
static void order_put(char c) { LONG i = InterlockedIncrement(&order_n) - 1; if (i < (LONG)sizeof order_log - 1) order_log[i] = c; }
static DWORD WINAPI order_member(void *p)
{
    BOOL before = p != NULL;
    HANDLE ctx = NULL;
    BOOL ok = AvRtJoinThreadOrderingGroup(&ctx, &order_id, before);
    CHECK(ok && ctx);
    /* a thread joins a group once */
    HANDLE again = (HANDLE)0x55;
    SetLastError(0xdead);
    CHECK(!AvRtJoinThreadOrderingGroup(&again, &order_id, !before) && GetLastError() == ERROR_ALREADY_EXISTS && again == (HANDLE)0x55);
    SetEvent(order_joined);
    if (!ok) return 1;
    for (int i = 0; i < 5; i++) {
        if (!AvRtWaitOnThreadOrderingGroup(ctx)) { order_put('!'); break; }
        order_put(before ? 'A' : 'B');
        if (order_late_ms && !before) {   /* too late for the period + timeout: dropped from the group */
            Sleep(order_late_ms);
            SetLastError(0xdead);
            CHECK(!AvRtWaitOnThreadOrderingGroup(ctx));
            order_late_err = GetLastError();
            break;
        }
    }
    CHECK(AvRtLeaveThreadOrderingGroup(ctx));
    SetLastError(0xdead);   /* the context is gone with it */
    CHECK(!AvRtWaitOnThreadOrderingGroup(ctx) && GetLastError() == ERROR_INVALID_HANDLE);
    return 0;
}
static HANDLE order_waiter_ctx;
static volatile LONG order_waiter_err;
static DWORD WINAPI order_waiter(void *p)
{
    (void)p;
    HANDLE ctx = NULL;
    CHECK(AvRtJoinThreadOrderingGroup(&ctx, &order_id, FALSE));
    SetEvent(order_joined);
    SetLastError(0xdead);
    BOOL r = AvRtWaitOnThreadOrderingGroup(ctx);   /* the parent never finishes its turn; then the group goes */
    order_waiter_err = r ? 0 : GetLastError();
    CHECK(AvRtLeaveThreadOrderingGroup(ctx));
    return 0;
}

/* joins as predecessor, takes one turn and overruns Period + Timeout */
static DWORD WINAPI order_late_pred(void *p)
{
    (void)p;
    HANDLE ctx = NULL;
    CHECK(AvRtJoinThreadOrderingGroup(&ctx, &order_id, TRUE));
    SetEvent(order_joined);
    CHECK(AvRtWaitOnThreadOrderingGroup(ctx));
    Sleep(100);
    SetLastError(0xdead);
    CHECK(!AvRtWaitOnThreadOrderingGroup(ctx));
    order_late_err = GetLastError();
    CHECK(AvRtLeaveThreadOrderingGroup(ctx));
    return 0;
}
/* waits on a context the main thread then deletes or leaves (p: join the group as a successor first) */
static HANDLE order_closed_ctx;
static volatile LONG order_closed_err;
static DWORD WINAPI order_closed_waiter(void *p)
{
    if (p) {
        HANDLE ctx = NULL;
        CHECK(AvRtJoinThreadOrderingGroup(&ctx, &order_id, FALSE));
        order_closed_ctx = ctx;
        SetEvent(order_joined);
    }
    SetLastError(0xdead);
    BOOL r = AvRtWaitOnThreadOrderingGroup(order_closed_ctx);
    order_closed_err = r ? 0 : GetLastError();
    return 0;
}

static void test_thread_ordering(void)
{
    HANDLE ctx = (HANDLE)0x77, ctx2;
    LARGE_INTEGER period, timeout;
    GUID id = test_group_id, nul = { 0 };
    period.QuadPart = 100000;   /* 10 ms */
    timeout.QuadPart = 10000000;

    /* errors */
    SetLastError(0xdead);
    CHECK(!AvRtCreateThreadOrderingGroup(NULL, &period, &id, &timeout) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!AvRtCreateThreadOrderingGroup(&ctx, NULL, &id, &timeout) && GetLastError() == ERROR_INVALID_PARAMETER && ctx == (HANDLE)0x77);
    SetLastError(0xdead);
    CHECK(!AvRtCreateThreadOrderingGroup(&ctx, &period, NULL, &timeout) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!AvRtCreateThreadOrderingGroupExW(&ctx, &period, &id, &timeout, L"No Such Task") && GetLastError() == ERROR_INVALID_TASK_NAME);
    SetLastError(0xdead);
    CHECK(!AvRtCreateThreadOrderingGroupExA(&ctx, &period, &id, &timeout, "No Such Task") && GetLastError() == ERROR_INVALID_TASK_NAME);
    SetLastError(0xdead);
    CHECK(!AvRtJoinThreadOrderingGroup(&ctx2, &id, TRUE) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdead);
    CHECK(!AvRtJoinThreadOrderingGroup(NULL, &id, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!AvRtWaitOnThreadOrderingGroup((HANDLE)0x12345678) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdead);
    CHECK(!AvRtWaitOnThreadOrderingGroup(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdead);
    CHECK(!AvRtLeaveThreadOrderingGroup((HANDLE)0x12345678) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdead);
    CHECK(!AvRtDeleteThreadOrderingGroup(NULL) && GetLastError() == ERROR_INVALID_HANDLE);

    /* a given GUID: kept, unique while the group lives; the parent cannot join or leave it */
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &period, &id, &timeout) && ctx);
    CHECK(IsEqualGUID(&id, &test_group_id));
    SetLastError(0xdead);
    CHECK(!AvRtCreateThreadOrderingGroup(&ctx2, &period, &id, NULL) && GetLastError() == ERROR_ALREADY_EXISTS);
    SetLastError(0xdead);
    CHECK(!AvRtJoinThreadOrderingGroup(&ctx2, &id, TRUE) && GetLastError() == ERROR_ALREADY_EXISTS);
    SetLastError(0xdead);
    CHECK(!AvRtLeaveThreadOrderingGroup(ctx) && GetLastError() == ERROR_INVALID_HANDLE);
    /* an MMCSS handle is no context, a context no MMCSS handle */
    DWORD idx = 0;
    HANDLE mm = AvSetMmThreadCharacteristicsA("Games", &idx);
    CHECK(mm != NULL);
    SetLastError(0xdead);
    CHECK(!AvRtWaitOnThreadOrderingGroup(mm) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdead);
    CHECK(!AvRevertMmThreadCharacteristics(ctx) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(AvRevertMmThreadCharacteristics(mm));
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));
    SetLastError(0xdead);   /* deleted: the context is gone, the GUID free again */
    CHECK(!AvRtDeleteThreadOrderingGroup(ctx) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdead);
    CHECK(!AvRtJoinThreadOrderingGroup(&ctx2, &id, TRUE) && GetLastError() == ERROR_NOT_FOUND);
    CHECK(AvRtCreateThreadOrderingGroupExA(&ctx, &period, &id, NULL, "Audio"));
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));

    /* Period and Timeout outside MSDN's 500 us .. 0x1FFFFFFFFFFFFFFF fail (review 213 L2: they
     * were clamped silently, and the largest values overflowed the deadline arithmetic) */
    GUID a = nul, b = nul;
    LARGE_INTEGER tiny = { .QuadPart = 4999 }, neg = { .QuadPart = -2 }, huge = { .QuadPart = 0x2000000000000000LL };
    LARGE_INTEGER min = { .QuadPart = 5000 }, max = { .QuadPart = 0x1FFFFFFFFFFFFFFFLL };
    LARGE_INTEGER inf = { .QuadPart = THREAD_ORDER_GROUP_INFINITE_TIMEOUT };
    LARGE_INTEGER *bad_p[] = { &tiny, &neg, &huge }, *bad_t[] = { &tiny, &neg, &huge };
    for (int i = 0; i < 3; i++) {
        ctx = (HANDLE)0x77;
        SetLastError(0xdead);
        CHECK(!AvRtCreateThreadOrderingGroup(&ctx, bad_p[i], &a, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && ctx == (HANDLE)0x77);
        SetLastError(0xdead);
        CHECK(!AvRtCreateThreadOrderingGroup(&ctx, &period, &a, bad_t[i]) && GetLastError() == ERROR_INVALID_PARAMETER && ctx == (HANDLE)0x77);
    }
    CHECK(IsEqualGUID(&a, &nul));
    /* the bounds themselves are accepted; the largest period and timeout keep working */
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &max, &a, &max));
    CHECK(AvRtWaitOnThreadOrderingGroup(ctx));   /* cycle 0: the parent's turn right away */
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));
    a = nul;
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &max, &a, NULL));   /* default timeout 5 * Period, capped */
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));
    a = nul;

    /* GUID_NULL: the service makes one up, a different one each time; the smallest period and an
     * infinite timeout are accepted */
    CHECK(AvRtCreateThreadOrderingGroupExW(&ctx, &min, &a, &inf, L"Pro Audio"));
    CHECK(AvRtCreateThreadOrderingGroup(&ctx2, &period, &b, NULL));
    CHECK(!IsEqualGUID(&a, &nul) && !IsEqualGUID(&b, &nul) && !IsEqualGUID(&a, &b));
    CHECK(AvRtWaitOnThreadOrderingGroup(ctx));   /* no other members: the parent's turn right away */
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));
    CHECK(AvRtDeleteThreadOrderingGroup(ctx2));

    /* the order: predecessor, parent, successor, once per period */
    order_id = nul;
    order_n = 0;
    memset(order_log, 0, sizeof order_log);
    order_joined = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &period, &order_id, &timeout));
    HANDLE t1 = CreateThread(NULL, 0, order_member, (void *)1, 0, NULL);
    WaitForSingleObject(order_joined, 5000);
    HANDLE t2 = CreateThread(NULL, 0, order_member, NULL, 0, NULL);
    WaitForSingleObject(order_joined, 5000);
    LARGE_INTEGER f, t0, tn;
    QueryPerformanceFrequency(&f);
    for (int i = 0; i < 5; i++) {
        CHECK(AvRtWaitOnThreadOrderingGroup(ctx));
        if (!i) QueryPerformanceCounter(&t0);
        order_put('P');
        Sleep(1);   /* work: the successor must still wait for it */
    }
    QueryPerformanceCounter(&tn);
    CHECK(AvRtWaitOnThreadOrderingGroup(ctx));   /* cycle 5: both members have left after their 5 turns */
    WaitForSingleObject(t1, 5000);
    WaitForSingleObject(t2, 5000);
    CloseHandle(t1); CloseHandle(t2);
    CHECK(!strcmp(order_log, "APBAPBAPBAPBAPB"));
    if (strcmp(order_log, "APBAPBAPBAPBAPB")) printf("order: %s\n", order_log);
    double ms = (double)(tn.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
    CHECK(ms >= 38.0);   /* 4 periods of 10 ms between the first and the fifth turn */
    if (ms < 38.0) printf("4 periods took %.1f ms\n", ms);
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));

    /* a member that misses period + timeout is dropped; the group goes on without it */
    LARGE_INTEGER p5 = { .QuadPart = 50000 }, to5 = { .QuadPart = 50000 };   /* 5 ms each */
    order_id = nul; order_n = 0; order_late_ms = 100; order_late_err = 0;
    memset(order_log, 0, sizeof order_log);
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &p5, &order_id, &to5));
    t2 = CreateThread(NULL, 0, order_member, NULL, 0, NULL);
    WaitForSingleObject(order_joined, 5000);
    int turns = 0;
    for (LONG start = GetTickCount(); GetTickCount() - start < 200 && turns < 1000; turns++)
        if (!AvRtWaitOnThreadOrderingGroup(ctx)) break;
    CHECK(turns >= 10);   /* the parent kept its turns while the successor overslept */
    WaitForSingleObject(t2, 5000);
    CloseHandle(t2);
    CHECK(order_late_err == ERROR_ACCESS_DENIED);
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));
    order_late_ms = 0;

    /* a late parent destroys the group: its members' waits fail, so does its own */
    order_id = nul;
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &p5, &order_id, &to5));
    HANDLE t3 = CreateThread(NULL, 0, order_waiter, NULL, 0, NULL);
    WaitForSingleObject(order_joined, 5000);
    CHECK(AvRtWaitOnThreadOrderingGroup(ctx));
    Sleep(100);
    CHECK(WaitForSingleObject(t3, 5000) == WAIT_OBJECT_0);
    {   /* the waiter slept: bug (topic 234), its CLOCK_MONOTONIC deadline went to a CLOCK_REALTIME wait, which
         * returned at once, so it spun a core for the whole wait */
        FILETIME c, e, k, u;
        CHECK(GetThreadTimes(t3, &c, &e, &k, &u));
        ULONGLONG cpu = ((ULONGLONG)k.dwHighDateTime << 32 | k.dwLowDateTime) + ((ULONGLONG)u.dwHighDateTime << 32 | u.dwLowDateTime);
        if (cpu > 500000) { printf("FAIL: the ordering-group waiter used %llu ms of CPU time in ~100 ms (spinning)\n", cpu / 10000); fails++; }
    }
    CloseHandle(t3);
    CHECK(order_waiter_err == ERROR_ACCESS_DENIED);
    SetLastError(0xdead);
    CHECK(!AvRtWaitOnThreadOrderingGroup(ctx) && GetLastError() == ERROR_ACCESS_DENIED);
    /* the dead group is no longer found by its GUID, even while a context of it is still open
     * (review 213 L1: Create with the same GUID failed ERROR_ALREADY_EXISTS until all left) */
    SetLastError(0xdead);
    CHECK(!AvRtJoinThreadOrderingGroup(&ctx2, &order_id, TRUE) && GetLastError() == ERROR_NOT_FOUND);
    GUID same = order_id;
    CHECK(AvRtCreateThreadOrderingGroup(&ctx2, &p5, &same, &to5) && IsEqualGUID(&same, &order_id));
    CHECK(AvRtDeleteThreadOrderingGroup(ctx2));
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));

    /* a late predecessor is dropped, but the parent still gets its turn (review 213 M1: all roles
     * shared the cycle's deadline, so the parent, released only after the predecessor was dropped,
     * was judged late at once and the whole group destroyed) */
    order_id = nul; order_late_err = 0;
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &p5, &order_id, &to5));
    t3 = CreateThread(NULL, 0, order_late_pred, NULL, 0, NULL);
    WaitForSingleObject(order_joined, 5000);
    turns = 0;
    BOOL all_ok = TRUE;
    for (LONG start = GetTickCount(); GetTickCount() - start < 200 && turns < 1000; turns++)
        if (!AvRtWaitOnThreadOrderingGroup(ctx)) { all_ok = FALSE; printf("parent wait %d: %lu\n", turns, GetLastError()); break; }
    CHECK(all_ok && turns >= 10);
    CHECK(WaitForSingleObject(t3, 5000) == WAIT_OBJECT_0);
    CloseHandle(t3);
    CHECK(order_late_err == ERROR_ACCESS_DENIED);
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));

    /* Delete/Leave of a context another thread waits on: that wait ends with ERROR_INVALID_HANDLE
     * (review 213 M2: the context, and with the last one the group, were freed under the waiter) */
    order_id = nul;
    LARGE_INTEGER sec = { .QuadPart = 10000000 };   /* 1 s: the second wait blocks for the next cycle */
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &sec, &order_id, &inf));
    CHECK(AvRtWaitOnThreadOrderingGroup(ctx));
    order_closed_ctx = ctx; order_closed_err = 0;
    t3 = CreateThread(NULL, 0, order_closed_waiter, NULL, 0, NULL);
    Sleep(50);
    CHECK(WaitForSingleObject(t3, 0) == WAIT_TIMEOUT);
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));
    CHECK(WaitForSingleObject(t3, 500) == WAIT_OBJECT_0);
    CloseHandle(t3);
    CHECK(order_closed_err == ERROR_INVALID_HANDLE);
    SetLastError(0xdead);
    CHECK(!AvRtWaitOnThreadOrderingGroup(ctx) && GetLastError() == ERROR_INVALID_HANDLE);
    /* the same for a member's context closed with Leave from another thread; the group lives on */
    order_id = nul;
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &sec, &order_id, &inf));
    CHECK(AvRtWaitOnThreadOrderingGroup(ctx));   /* the parent's turn of cycle 0, never ended */
    order_closed_ctx = NULL; order_closed_err = 0;
    t3 = CreateThread(NULL, 0, order_closed_waiter, (void *)1, 0, NULL);   /* joins as a successor of cycle 0 */
    WaitForSingleObject(order_joined, 5000);
    ctx2 = order_closed_ctx;
    CHECK(ctx2 != NULL);
    Sleep(50);
    CHECK(WaitForSingleObject(t3, 0) == WAIT_TIMEOUT);   /* waits for the parent */
    CHECK(AvRtLeaveThreadOrderingGroup(ctx2));
    CHECK(WaitForSingleObject(t3, 500) == WAIT_OBJECT_0);
    CloseHandle(t3);
    CHECK(order_closed_err == ERROR_INVALID_HANDLE);
    SetLastError(0xdead);
    CHECK(!AvRtLeaveThreadOrderingGroup(ctx2) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));

    /* deleting the group wakes a waiting member: ERROR_ACCESS_DENIED, its context stays until Leave */
    order_id = nul; order_waiter_err = 0;
    CHECK(AvRtCreateThreadOrderingGroup(&ctx, &period, &order_id, &inf));
    t3 = CreateThread(NULL, 0, order_waiter, NULL, 0, NULL);
    WaitForSingleObject(order_joined, 5000);
    CHECK(AvRtWaitOnThreadOrderingGroup(ctx));   /* the parent's turn; the successor waits for its end */
    Sleep(50);
    CHECK(WaitForSingleObject(t3, 0) == WAIT_TIMEOUT);   /* infinite timeout: still waiting */
    CHECK(AvRtDeleteThreadOrderingGroup(ctx));
    CHECK(WaitForSingleObject(t3, 5000) == WAIT_OBJECT_0);
    CloseHandle(t3);
    CHECK(order_waiter_err == ERROR_ACCESS_DENIED);
    CloseHandle(order_joined);
}

int main(int argc, char **argv)
{
    if (argc > 1) mode = argv[1];
    const char *lp = getenv("TITANIA_TEST_RTKIT_LOG");
    if (lp) snprintf(log_path, sizeof log_path, "%s", lp);
    CHECK(my_sched().policy >= 0);   /* /proc readable through Z: */
    if (!strcmp(mode, "xcpu")) {
        if (!rt_allowed()) { printf("AVRT XCPU SKIP (RLIMIT_RTPRIO is 0)\n"); return 0; }
        test_xcpu();
        printf(fails ? "AVRT XCPU FAILED (%d)\n" : "AVRT XCPU OK\n", fails);
        return fails != 0;
    }
    if (*mode) {
        test_broker();
        printf(fails ? "AVRT %s FAILED (%d)\n" : "AVRT BROKER OK (%s)\n", mode, fails);
        return fails != 0;
    }
    test_errors();
    test_handles();
    test_responsiveness();
    test_registry_tasks();
    test_local_scheduling();
    test_other_thread();
    test_concurrent();
    test_thread_ordering();
    printf("realtime %s (cap %d), nice floor %d\n", rt_allowed() ? "allowed" : "not allowed", rt_cap(), nice_floor());
    printf(fails ? "AVRT FAILED (%d)\n" : "AVRT OK\n", fails);
    return fails != 0;
}
