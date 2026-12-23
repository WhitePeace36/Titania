/* Regression test for Wave 1440 sync / handle-table / IOCP / NtQueryInfo optimizations:
 *  - 64-stripe handle table overflow (> 1024 handles/thread), exact GetProcessHandleCount,
 *    DuplicateHandle fast path (DUPLICATE_SAME_ACCESS, DUPLICATE_SAME_ATTRIBUTES,
 *    DUPLICATE_CLOSE_SOURCE, PAGE_GUARD preservation on invalid src)
 *  - Per-thread tt_object free cache + thread-exit flush
 *  - SystemTimeOfDayInformation lock-free TZ bias cache + ProcessDebugPort/PBI/TBI
 *  - SRWLOCK SRW_WBARRIER -> SRW_WWAIT_ONE promotion + SRW_SWAIT wakeup (zero lost wakeups)
 *  - IOCP WaitForSingleObject Dekker wake + NtQueryIoCompletion exact depth + last-close abandon
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
    } \
} while (0)

typedef LONG (NTAPI *pNtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *pNtQueryInformationThread_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *pNtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *pNtQueryIoCompletion_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

/* ---- 1. Striped handle table overflow, DuplicateHandle flags & PAGE_GUARD ---- */
static DWORD WINAPI churn_thread_proc(LPVOID arg)
{
    HANDLE base = (HANDLE)arg;
    HANDLE self = GetCurrentProcess();
    for (int i = 0; i < 200; i++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "churn CreateEventW");
        HANDLE dup = NULL;
        CHECK(DuplicateHandle(self, base, self, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && dup != NULL,
              "churn DuplicateHandle");
        CHECK(CloseHandle(dup), "churn CloseHandle(dup)");
        CHECK(CloseHandle(ev), "churn CloseHandle(ev)");
    }
    return 0;
}

static void test_striped_handles_and_dup(void)
{
    HANDLE self = GetCurrentProcess();
    DWORD hc0 = 0, hc1 = 0, hc2 = 0;
    CHECK(GetProcessHandleCount(self, &hc0), "GetProcessHandleCount initial");

    HANDLE base = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(base != NULL, "base CreateEventW");
    CHECK(GetProcessHandleCount(self, &hc1) && hc1 == hc0 + 1,
          "handle count +1: got %lu expected %lu", (unsigned long)hc1, (unsigned long)(hc0 + 1));

    /* Allocate 1400 duplicates on one thread (> 1024 single-stripe capacity) to test overflow
     * AND verify no kernel handle collides with reserved user-object handles [0x4E00, 0x4E40). */
    enum { NOVER = 1400 };
    HANDLE hs[NOVER];
    for (int i = 0; i < NOVER; i++) {
        hs[i] = NULL;
        BOOL ok = DuplicateHandle(self, base, self, &hs[i], 0, (i & 1) ? TRUE : FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(ok && hs[i] != NULL && hs[i] != base, "overflow dup %d", i);
        uintptr_t hv = (uintptr_t)hs[i];
        CHECK(hv < 0x4E00u || hv >= 0x4E40u, "dup %d collided with user-object range: %p", i, hs[i]);
        DWORD info = 0;
        CHECK(GetHandleInformation(hs[i], &info) && info == ((i & 1) ? HANDLE_FLAG_INHERIT : 0u),
              "dup %d inherit flag=%lu", i, (unsigned long)info);
    }
    /* Verify GetProcessWindowStation() (0x4E00) stays intact while >100 handles are open on main thread. */
    HWINSTA ws = GetProcessWindowStation();
    CHECK(ws != NULL, "GetProcessWindowStation");
    if (ws) {
        DWORD ws_fl = 0;
        CHECK(GetHandleInformation((HANDLE)ws, &ws_fl), "GetHandleInformation(winsta)");
        HANDLE ws_dup = NULL;
        CHECK(DuplicateHandle(self, (HANDLE)ws, self, &ws_dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && ws_dup != NULL,
              "DuplicateHandle(winsta)");
        if (ws_dup) CHECK(CloseHandle(ws_dup), "CloseHandle(ws_dup)");
    }
    CHECK(GetProcessHandleCount(self, &hc2) && hc2 == hc1 + NOVER,
          "handle count +%d: got %lu expected %lu", NOVER, (unsigned long)hc2, (unsigned long)(hc1 + NOVER));
    for (int i = 0; i < NOVER; i++)
        CHECK(CloseHandle(hs[i]), "close overflow dup %d", i);
    CHECK(GetProcessHandleCount(self, &hc2) && hc2 == hc1,
          "handle count restored after overflow: got %lu expected %lu", (unsigned long)hc2, (unsigned long)hc1);

    /* DUPLICATE_SAME_ATTRIBUTES (4) preserves HANDLE_FLAG_INHERIT and HANDLE_FLAG_PROTECT_FROM_CLOSE. */
    HANDLE src_attr = NULL;
    CHECK(DuplicateHandle(self, base, self, &src_attr, 0, TRUE, DUPLICATE_SAME_ACCESS), "dup src_attr");
    CHECK(SetHandleInformation(src_attr, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "set protect");
    HANDLE dst_attr = NULL;
    CHECK(DuplicateHandle(self, src_attr, self, &dst_attr, 0, FALSE, DUPLICATE_SAME_ACCESS | 4u), "dup SAME_ATTRIBUTES");
    DWORD fl = 0;
    CHECK(GetHandleInformation(dst_attr, &fl) && fl == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE),
          "SAME_ATTRIBUTES flags=%lu", (unsigned long)fl);
    CHECK(SetHandleInformation(dst_attr, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "unprotect dst_attr");
    CHECK(SetHandleInformation(src_attr, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "unprotect src_attr");
    CHECK(CloseHandle(dst_attr) && CloseHandle(src_attr), "close attr handles");

    /* Invalid src must NOT lift PAGE_GUARD on dst. */
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc PAGE_GUARD");
    DWORD oldp = 0;
    CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD");
    SetLastError(0);
    BOOL bad = DuplicateHandle(self, (HANDLE)(uintptr_t)0x3FFFCu, self, (HANDLE *)pg, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CHECK(!bad && GetLastError() == ERROR_INVALID_HANDLE, "invalid src dup gle=%lu", (unsigned long)GetLastError());
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(pg, &mbi, sizeof(mbi)) && (mbi.Protect & PAGE_GUARD) != 0,
          "PAGE_GUARD preserved on dst after invalid src (prot=%#lx)", (unsigned long)mbi.Protect);
    VirtualFree(pg, 0, MEM_RELEASE);

    /* Multi-thread handle & tt_object free-cache churn + thread-exit flush. */
    HANDLE ths[8];
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 8; i++) {
            ths[i] = CreateThread(NULL, 0, churn_thread_proc, base, 0, NULL);
            CHECK(ths[i] != NULL, "churn CreateThread %d", i);
        }
        CHECK(WaitForMultipleObjects(8, ths, TRUE, 15000) == WAIT_OBJECT_0, "churn join");
        for (int i = 0; i < 8; i++) CloseHandle(ths[i]);
    }
    CHECK(CloseHandle(base), "close base");
    CHECK(GetProcessHandleCount(self, &hc2) && hc2 == hc0,
          "handle count exact after churn: got %lu expected %lu", (unsigned long)hc2, (unsigned long)hc0);
}

/* ---- 2. SRWLOCK SRW_WBARRIER -> SRW_WWAIT_ONE promotion & SRW_SWAIT wakeup ---- */
typedef struct {
    SRWLOCK srw;
    volatile LONG stage;
    volatile LONG writes;
    uint64_t a, b;
} SrwPromoCtx;

static DWORD WINAPI srw_writer_promo(LPVOID arg)
{
    SrwPromoCtx *c = (SrwPromoCtx *)arg;
    while (InterlockedCompareExchange(&c->stage, 0, 0) < 1) SwitchToThread();
    InterlockedExchange(&c->stage, 2);
    AcquireSRWLockExclusive(&c->srw);
    c->a++;
    c->b++;
    InterlockedIncrement(&c->writes);
    ReleaseSRWLockExclusive(&c->srw);
    return 0;
}

static DWORD WINAPI srw_reader_promo(LPVOID arg)
{
    SrwPromoCtx *c = (SrwPromoCtx *)arg;
    while (InterlockedCompareExchange(&c->stage, 0, 0) < 2) SwitchToThread();
    Sleep(5); /* Let writer enter SRW_WBARRIER and promote to SRW_WWAIT_ONE */
    CHECK(!TryAcquireSRWLockShared(&c->srw), "TryAcquireSRWLockShared yields to waiting writer");
    AcquireSRWLockShared(&c->srw);
    CHECK(c->a == c->b && c->a == 1, "reader saw writer update a=%llu b=%llu",
          (unsigned long long)c->a, (unsigned long long)c->b);
    ReleaseSRWLockShared(&c->srw);
    return 0;
}

static void test_srw_barrier_promotion(void)
{
    SrwPromoCtx c;
    memset(&c, 0, sizeof(c));
    InitializeSRWLock(&c.srw);

    AcquireSRWLockShared(&c.srw);
    HANDLE tw = CreateThread(NULL, 0, srw_writer_promo, &c, 0, NULL);
    HANDLE tr = CreateThread(NULL, 0, srw_reader_promo, &c, 0, NULL);
    CHECK(tw && tr, "srw promo threads");
    InterlockedExchange(&c.stage, 1);
    Sleep(25); /* Hold shared lock past spin budget so writer promotes SRW_WBARRIER -> SRW_WWAIT_ONE and reader sets SRW_SWAIT */
    ReleaseSRWLockShared(&c.srw);

    HANDLE both[2] = { tw, tr };
    CHECK(WaitForMultipleObjects(2, both, TRUE, 10000) == WAIT_OBJECT_0, "srw promo join (no lost wakeup)");
    CHECK(c.writes == 1 && c.a == 1 && c.b == 1, "srw promo result");
    CloseHandle(tw);
    CloseHandle(tr);
}

/* ---- 3. IOCP Dekker WaitForSingleObject wake, NtQueryIoCompletion depth & abandon ---- */
static DWORD WINAPI iocp_wfso_waiter(LPVOID arg)
{
    HANDLE iocp = (HANDLE)arg;
    DWORD r = WaitForSingleObject(iocp, 5000);
    CHECK(r == WAIT_OBJECT_0, "WFSO(iocp) woke on 0->1 post (r=%lu)", (unsigned long)r);
    return 0;
}

static DWORD WINAPI iocp_abandon_waiter(LPVOID arg)
{
    HANDLE iocp = (HANDLE)arg;
    DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED ov = NULL;
    SetLastError(0);
    BOOL ok = GetQueuedCompletionStatus(iocp, &b, &k, &ov, 5000);
    CHECK(!ok && GetLastError() == ERROR_ABANDONED_WAIT_0,
          "GQCS abandon ok=%d gle=%lu", ok, (unsigned long)GetLastError());
    return 0;
}

static void test_iocp_dekker_and_depth(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtQueryIoCompletion_t qio = (pNtQueryIoCompletion_t)(void *)GetProcAddress(ntdll, "NtQueryIoCompletion");
    CHECK(qio != NULL, "resolve NtQueryIoCompletion");

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");

    /* Verify WFSO on empty IOCP wakes immediately when PostQueuedCompletionStatus transitions 0 -> 1. */
    for (int iter = 0; iter < 16; iter++) {
        CHECK(WaitForSingleObject(iocp, 0) == WAIT_TIMEOUT, "iocp empty before WFSO");
        HANDLE tw = CreateThread(NULL, 0, iocp_wfso_waiter, iocp, 0, NULL);
        CHECK(tw != NULL, "iocp_wfso_waiter thread");
        if (iter & 1) Sleep(2);
        CHECK(PostQueuedCompletionStatus(iocp, 42, 0x1234, (LPOVERLAPPED)(uintptr_t)0x1000), "post for WFSO");
        CHECK(WaitForSingleObject(tw, 5000) == WAIT_OBJECT_0, "iocp_wfso_waiter join");
        CloseHandle(tw);
        DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &b, &k, &ov, 0) && b == 42 && k == 0x1234, "drain WFSO packet");
    }

    /* Verify NtQueryIoCompletion reports exact queue depth across pushes and pops. */
    for (int i = 0; i < 5; i++)
        CHECK(PostQueuedCompletionStatus(iocp, (DWORD)i, 1, NULL), "post depth %d", i);
    ULONG depth = 99, rl = 0;
    CHECK(qio(iocp, 0, &depth, sizeof(depth), &rl) == 0 && depth == 5 && rl == 4,
          "NtQueryIoCompletion depth=5 got=%lu", (unsigned long)depth);
    for (int i = 0; i < 2; i++) {
        DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &b, &k, &ov, 0), "pop depth %d", i);
    }
    CHECK(qio(iocp, 0, &depth, sizeof(depth), &rl) == 0 && depth == 3,
          "NtQueryIoCompletion depth=3 got=%lu", (unsigned long)depth);
    for (int i = 0; i < 3; i++) {
        DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &b, &k, &ov, 0), "pop rem %d", i);
    }
    CHECK(qio(iocp, 0, &depth, sizeof(depth), &rl) == 0 && depth == 0,
          "NtQueryIoCompletion depth=0 got=%lu", (unsigned long)depth);

    /* Last close wakes blocked GQCS waiter with ERROR_ABANDONED_WAIT_0. */
    HANDLE ta = CreateThread(NULL, 0, iocp_abandon_waiter, iocp, 0, NULL);
    CHECK(ta != NULL, "iocp_abandon_waiter thread");
    Sleep(5);
    CHECK(CloseHandle(iocp), "CloseHandle(iocp)");
    CHECK(WaitForSingleObject(ta, 5000) == WAIT_OBJECT_0, "iocp_abandon_waiter join");
    CloseHandle(ta);
}

/* ---- 4. NtQuerySystemInformation(TimeOfDay) TZ cache & NtQueryInfo* ---- */
typedef struct {
    int64_t BootTime, CurrentTime, TimeZoneBias;
    ULONG TimeZoneId, Reserved;
    uint64_t BootTimeBias, SleepTimeBias;
} MyTOD;

static DWORD WINAPI tod_poll_thread(LPVOID arg)
{
    pNtQuerySystemInformation_t qsi = (pNtQuerySystemInformation_t)arg;
    int64_t prev_cur = 0;
    TIME_ZONE_INFORMATION tzi;
    DWORD want = GetTimeZoneInformation(&tzi);   /* Windows 11 26100 in a zone without daylight saving time: 0 (the check was "1 or 2") */
    for (int i = 0; i < 500; i++) {
        MyTOD tod;
        ULONG rl = 0;
        LONG st = qsi(3, &tod, sizeof(tod), &rl);
        CHECK(st == 0 && rl == sizeof(tod), "QSI TOD st=%#lx rl=%lu", (unsigned long)st, (unsigned long)rl);
        CHECK(tod.BootTime > 0 && tod.CurrentTime >= tod.BootTime && tod.CurrentTime >= prev_cur,
              "QSI TOD monotonic");
        CHECK(want <= 2 && tod.TimeZoneId == want, "QSI TOD tz_id=%lu, GetTimeZoneInformation %lu", (unsigned long)tod.TimeZoneId, (unsigned long)want);
        prev_cur = tod.CurrentTime;
    }
    return 0;
}

static void test_nt_query_info_tz(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtQuerySystemInformation_t qsi = (pNtQuerySystemInformation_t)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation");
    pNtQueryInformationProcess_t qip = (pNtQueryInformationProcess_t)(void *)GetProcAddress(ntdll, "NtQueryInformationProcess");
    CHECK(qsi && qip, "resolve QSI/QIP");

    ULONG_PTR dbg = 0x1234;
    ULONG rl = 0;
    CHECK(qip(GetCurrentProcess(), 7, &dbg, sizeof(dbg), &rl) == 0 && dbg == 0 && rl == sizeof(dbg),
          "ProcessDebugPort self");

    HANDLE dup_self = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &dup_self,
                          PROCESS_QUERY_INFORMATION, FALSE, 0), "dup self proc");
    dbg = 0x5678;
    CHECK(qip(dup_self, 7, &dbg, sizeof(dbg), &rl) == 0 && dbg == 0, "ProcessDebugPort real handle");
    CloseHandle(dup_self);

    HANDLE ths[8];
    for (int i = 0; i < 8; i++) {
        ths[i] = CreateThread(NULL, 0, tod_poll_thread, (LPVOID)qsi, 0, NULL);
        CHECK(ths[i] != NULL, "tod_poll_thread %d", i);
    }
    CHECK(WaitForMultipleObjects(8, ths, TRUE, 10000) == WAIT_OBJECT_0, "tod_poll join");
    for (int i = 0; i < 8; i++) CloseHandle(ths[i]);
}

int main(void)
{
    test_striped_handles_and_dup();
    test_srw_barrier_promotion();
    test_iocp_dekker_and_depth();
    test_nt_query_info_tz();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_OPT_SYNC_DUP_NTQ_1440 FAILED (%ld errors)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_OPT_SYNC_DUP_NTQ_1440 OK\n");
    return 0;
}
