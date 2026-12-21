/* Wave 968: Sweep Pack 16 Win11 10.0.26100 sync/timer/job/threadpool/keyed-event parity. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService; } OA_;
typedef struct {
    ULONG Version;
    DWORD Flags;
    union {
        struct { HMODULE Mod; ULONG Id; ULONG Cnt; LPWSTR *Strs; } Detailed;
        LPWSTR Simple;
    } Reason;
} RC_;

static volatile LONG g_apc_hits = 0;
static void CALLBACK timer_apc_cb(LPVOID arg, DWORD lo, DWORD hi)
{
    (void)lo; (void)hi;
    if (arg == (LPVOID)(uintptr_t)0x5678u) InterlockedIncrement(&g_apc_hits);
}

static volatile LONG g_tp_wait_hits = 0;
static volatile TP_WAIT_RESULT g_tp_wait_res = 0xDEADBEEFu;
static void CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)wait;
    g_tp_wait_res = res;
    InterlockedIncrement(&g_tp_wait_hits);
}

static void *ntproc(const char *name)
{
    HMODULE m = GetModuleHandleW(L"ntdll.dll");
    return m ? (void *)(uintptr_t)GetProcAddress(m, name) : NULL;
}

static void test_open_empty_names(void)
{
    SetLastError(0);
    CHECK(OpenEventW(EVENT_ALL_ACCESS, FALSE, L"") == NULL && GetLastError() == ERROR_INVALID_HANDLE, "OpenEventW empty gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(OpenEventA(EVENT_ALL_ACCESS, FALSE, "") == NULL && GetLastError() == ERROR_INVALID_HANDLE, "OpenEventA empty gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(OpenEventW(EVENT_ALL_ACCESS, FALSE, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "OpenEventW NULL gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(OpenMutexW(MUTEX_ALL_ACCESS, FALSE, L"") == NULL && GetLastError() == ERROR_INVALID_HANDLE, "OpenMutexW empty gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(OpenSemaphoreW(SEMAPHORE_ALL_ACCESS, FALSE, L"") == NULL && GetLastError() == ERROR_INVALID_HANDLE, "OpenSemaphoreW empty gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(OpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, L"") == NULL && GetLastError() == ERROR_INVALID_HANDLE, "OpenWaitableTimerW empty gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, L"") == NULL && GetLastError() == ERROR_INVALID_HANDLE, "OpenJobObjectW empty gle=%lu", (unsigned long)GetLastError());
}

static void test_cs_and_cv(void)
{
    CRITICAL_SECTION cs;
    SetLastError(0);
    CHECK(!InitializeCriticalSectionEx(&cs, 0x80000000u, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CSEx spinhi");
    SetLastError(0);
    CHECK(!InitializeCriticalSectionEx(&cs, 0xFFFFFFFFu, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CSEx spinmax");
    SetLastError(0);
    CHECK(!InitializeCriticalSectionEx(&cs, 0, 0x80000000u) && GetLastError() == ERROR_INVALID_PARAMETER, "CSEx flaghi");
    SetLastError(0);
    CHECK(!InitializeCriticalSectionEx(&cs, 0, 0xFFFFFFFFu) && GetLastError() == ERROR_INVALID_PARAMETER, "CSEx flagall");
    CHECK(InitializeCriticalSectionEx(&cs, 0, 1u), "CSEx low flag 1");
    DeleteCriticalSection(&cs);
    CHECK(InitializeCriticalSectionEx(&cs, 0, CRITICAL_SECTION_NO_DEBUG_INFO), "CSEx nodbg");
    DeleteCriticalSection(&cs);
    {
        typedef NTSTATUS_ (WINAPI *fn_RtlInitCSSpin)(PCRITICAL_SECTION, ULONG);
        typedef NTSTATUS_ (WINAPI *fn_RtlDelCS)(PCRITICAL_SECTION);
        fn_RtlInitCSSpin pInitSpin = (fn_RtlInitCSSpin)ntproc("RtlInitializeCriticalSectionAndSpinCount");
        fn_RtlDelCS pDelCS = (fn_RtlDelCS)ntproc("RtlDeleteCriticalSection");
        if (pInitSpin && pDelCS) {
            CHECK(pInitSpin(&cs, 0x80000000u | 4000u) == 0, "RtlInitializeCriticalSectionAndSpinCount bit-31 spin");
            pDelCS(&cs);
        }
    }

    typedef NTSTATUS_ (WINAPI *fn_RtlSleepSRW)(PCONDITION_VARIABLE, PSRWLOCK, const LARGE_INTEGER *, ULONG);
    fn_RtlSleepSRW pRtlSleep = (fn_RtlSleepSRW)ntproc("RtlSleepConditionVariableSRW");
    CONDITION_VARIABLE cv;
    SRWLOCK srw;
    InitializeConditionVariable(&cv);
    InitializeSRWLock(&srw);
    AcquireSRWLockExclusive(&srw);
    SetLastError(0);
    CHECK(!SleepConditionVariableSRW(&cv, &srw, 0, 2u) && GetLastError() == ERROR_INVALID_PARAMETER, "SleepCVSRW badf=2 gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SleepConditionVariableSRW(&cv, &srw, 0, 0xFFFFFFFEu) && GetLastError() == ERROR_INVALID_PARAMETER, "SleepCVSRW badf=all");
    if (pRtlSleep) {
        LARGE_INTEGER z = { .QuadPart = 0 };
        CHECK(pRtlSleep(&cv, &srw, &z, 2u) == (NTSTATUS_)0xC000000D, "RtlSleepCVSRW badf=2");
    }
    ReleaseSRWLockExclusive(&srw);

    AcquireSRWLockShared(&srw);
    SetLastError(0);
    CHECK(!SleepConditionVariableSRW(&cv, &srw, 0, 3u) && GetLastError() == ERROR_INVALID_PARAMETER, "SleepCVSRW shared badf=3 gle=%lu", (unsigned long)GetLastError());
    ReleaseSRWLockShared(&srw);
}

static void test_timers(void)
{
    typedef BOOL (WINAPI *fn_SWTE)(HANDLE, const LARGE_INTEGER *, LONG, PTIMERAPCROUTINE, LPVOID, RC_ *, ULONG);
    fn_SWTE pSWTE = (fn_SWTE)(uintptr_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetWaitableTimerEx");
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(tm != NULL, "CreateWaitableTimerW");
    if (!tm) return;

    LARGE_INTEGER due_neg1 = { .QuadPart = -1 };
    for (int i = 0; i < 5; i++) {
        g_apc_hits = 0;
        CHECK(SetWaitableTimer(tm, &due_neg1, 0, timer_apc_cb, (LPVOID)(uintptr_t)0x5678u, FALSE), "SetWaitableTimer apc iter %d", i);
        DWORD w = WaitForSingleObjectEx(tm, 200, TRUE);
        SleepEx(0, TRUE);
        CHECK((w == WAIT_OBJECT_0 || w == WAIT_IO_COMPLETION) && g_apc_hits == 1, "timer apc iter %d: w=0x%lx hits=%ld", i, (unsigned long)w, (long)g_apc_hits);
        CancelWaitableTimer(tm);
    }

    if (pSWTE) {
        LARGE_INTEGER far_due = { .QuadPart = -1000000000LL };
        RC_ bad_ver = { 0 };
        bad_ver.Version = 99;
        bad_ver.Flags = 1;
        SetLastError(0);
        CHECK(!pSWTE(tm, &far_due, 0, NULL, NULL, &bad_ver, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SWTE bad ver gle=%lu", (unsigned long)GetLastError());

        RC_ bad_fl = { 0 };
        bad_fl.Version = 0;
        bad_fl.Flags = 0;
        SetLastError(0);
        CHECK(!pSWTE(tm, &far_due, 0, NULL, NULL, &bad_fl, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SWTE bad flags");
    }
    CloseHandle(tm);
}

static void test_jobs(void)
{
    WCHAR jname[64];
    wsprintfW(jname, L"Local\\w968_job_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE j = CreateJobObjectW(NULL, jname);
    CHECK(j != NULL, "CreateJobObjectW");
    if (!j) return;

    SetLastError(0);
    CHECK(OpenJobObjectW(0, FALSE, jname) == NULL && GetLastError() == ERROR_ACCESS_DENIED, "OpenJobObjectW acc=0 gle=%lu", (unsigned long)GetLastError());

    JOBOBJECT_END_OF_JOB_TIME_INFORMATION eoj;
    eoj.EndOfJobTimeAction = 99;
    SetLastError(0);
    CHECK(!SetInformationJobObject(j, JobObjectEndOfJobTimeInformation, &eoj, sizeof(eoj)) && GetLastError() == ERROR_INVALID_PARAMETER, "SetJob eojet=99");
    eoj.EndOfJobTimeAction = JOB_OBJECT_POST_AT_END_OF_JOB;
    CHECK(SetInformationJobObject(j, JobObjectEndOfJobTimeInformation, &eoj, sizeof(eoj)), "SetJob eojet=1");
    eoj.EndOfJobTimeAction = 0;
    DWORD rl = 0;
    CHECK(QueryInformationJobObject(j, JobObjectEndOfJobTimeInformation, &eoj, sizeof(eoj), &rl) && rl == 4 && eoj.EndOfJobTimeAction == JOB_OBJECT_POST_AT_END_OF_JOB, "QueryJob eojet roundtrip");

    BYTE buf[144];
    memset(buf, 0, sizeof(buf));
    SetLastError(0);
    CHECK(!SetInformationJobObject(j, JobObjectBasicAccountingInformation, buf, sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)) && GetLastError() == ERROR_INVALID_PARAMETER, "SetJob acct ro");

    rl = 0xDEADBEEFu;
    SetLastError(0);
    CHECK(!QueryInformationJobObject(j, JobObjectAssociateCompletionPortInformation, buf, 16, &rl) && GetLastError() == ERROR_INVALID_PARAMETER, "QueryJob iocp");
    if (sizeof(void *) == 8) CHECK(rl == 16u, "QueryJob iocp x64 rl=%lu", (unsigned long)rl);
    else CHECK(rl == 0xDEADBEEFu, "QueryJob iocp x86 rl=0x%lx", (unsigned long)rl);

    /* WoW64 retlen propagation: acct/ioacct/notif/viol write 0 on x86, while blim/extlim leave rl untouched */
    rl = 0xDEADBEEFu;
    CHECK(!QueryInformationJobObject(j, JobObjectBasicAccountingInformation, buf, 0, &rl) && GetLastError() == ERROR_BAD_LENGTH, "QueryJob acct_zero");
    if (sizeof(void *) == 4) CHECK(rl == 0u, "QueryJob acct_zero x86 rl=%lu", (unsigned long)rl);
    else CHECK(rl == 0xDEADBEEFu, "QueryJob acct_zero x64 rl=0x%lx", (unsigned long)rl);

    rl = 0xDEADBEEFu;
    CHECK(!QueryInformationJobObject(j, JobObjectBasicLimitInformation, buf, 16, &rl) && GetLastError() == ERROR_BAD_LENGTH, "QueryJob blim_short");
    CHECK(rl == 0xDEADBEEFu, "QueryJob blim_short rl=0x%lx", (unsigned long)rl);

    CloseHandle(j);
}

static void test_threadpool_and_tq(void)
{
    /* CreateThreadpool(reserved != NULL) raises STATUS_INVALID_PARAMETER on Win11 26100: tests/wave_1008_sweep65_66.c */

    PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, NULL, NULL);
    HANDLE evSig = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE evUns = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(wt && evSig && evUns, "TP wait setup");
    if (wt && evSig && evUns) {
        FILETIME ft0 = { 0, 0 };
        for (int i = 0; i < 5; i++) {
            g_tp_wait_hits = 0; g_tp_wait_res = 0xDEADBEEFu;
            SetThreadpoolWait(wt, evSig, &ft0);
            for (int k = 0; k < 50 && g_tp_wait_hits == 0; k++) Sleep(1);
            WaitForThreadpoolWaitCallbacks(wt, FALSE);
            CHECK(g_tp_wait_hits == 1 && g_tp_wait_res == WAIT_OBJECT_0, "TP wait signaled iter %d res=0x%lx", i, (unsigned long)g_tp_wait_res);

            g_tp_wait_hits = 0; g_tp_wait_res = 0xDEADBEEFu;
            SetThreadpoolWait(wt, evUns, &ft0);
            for (int k = 0; k < 50 && g_tp_wait_hits == 0; k++) Sleep(1);
            WaitForThreadpoolWaitCallbacks(wt, FALSE);
            CHECK(g_tp_wait_hits == 1 && g_tp_wait_res == WAIT_TIMEOUT, "TP wait timeout0 iter %d res=0x%lx", i, (unsigned long)g_tp_wait_res);
        }
        SetThreadpoolWait(wt, NULL, NULL);
        WaitForThreadpoolWaitCallbacks(wt, TRUE);
        CloseThreadpoolWait(wt);
    }
    if (evSig) CloseHandle(evSig);
    if (evUns) CloseHandle(evUns);

    HANDLE tq = CreateTimerQueue();
    CHECK(tq != NULL, "CreateTimerQueue");
    if (tq) {
        HANDLE ht = NULL;
        CHECK(CreateTimerQueueTimer(&ht, tq, NULL, NULL, 60000, 0, WT_EXECUTEONLYONCE) && ht != NULL, "CreateTimerQueueTimer NULL cb");
        if (ht) CHECK(DeleteTimerQueueTimer(tq, ht, INVALID_HANDLE_VALUE), "DeleteTimerQueueTimer NULL cb");
        CHECK(DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE), "DeleteTimerQueueEx");
    }
}

static void test_keyed_initonce_ntquery(void)
{
    typedef NTSTATUS_ (WINAPI *fn_NtCKE)(PHANDLE, ACCESS_MASK, OA_ *, ULONG);
    typedef NTSTATUS_ (WINAPI *fn_NtOpen)(PHANDLE, ACCESS_MASK, OA_ *);
    typedef NTSTATUS_ (WINAPI *fn_NtQSync)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    fn_NtCKE pCKE = (fn_NtCKE)ntproc("NtCreateKeyedEvent");
    fn_NtOpen pOKE = (fn_NtOpen)ntproc("NtOpenKeyedEvent");
    fn_NtOpen pOEv = (fn_NtOpen)ntproc("NtOpenEvent");
    fn_NtQSync pQMtx = (fn_NtQSync)ntproc("NtQueryMutant");
    fn_NtQSync pQTmr = (fn_NtQSync)ntproc("NtQueryTimer");

    HANDLE h = (HANDLE)(uintptr_t)0x1234u;
    if (pCKE) {
        /* Win11 26100: NtCreateKeyedEvent probes and zeroes *out before the flag check (wave_1232 #7, Wine om.c) */
        CHECK(pCKE(&h, 0x001F0003u, NULL, 1u) == (NTSTATUS_)0xC00000F2 && h == NULL, "NtCreateKeyedEvent badflag 1");
        h = (HANDLE)(uintptr_t)0x1234u;
        CHECK(pCKE(&h, 0x001F0003u, NULL, 0xFFFFFFFFu) == (NTSTATUS_)0xC00000F2 && h == NULL, "NtCreateKeyedEvent badflag all");
    }
    if (pOKE) CHECK(pOKE(&h, 0x001F0003u, NULL) == (NTSTATUS_)0xC000000D, "NtOpenKeyedEvent NULL oa");
    if (pOEv) CHECK(pOEv(&h, EVENT_ALL_ACCESS, NULL) == (NTSTATUS_)0xC000000D, "NtOpenEvent NULL oa");

    INIT_ONCE io;
    InitOnceInitialize(&io);
    BOOL pend = FALSE;
    SetLastError(0);
    CHECK(!InitOnceBeginInitialize(&io, INIT_ONCE_INIT_FAILED, &pend, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "InitOnceBegin INIT_FAILED");
    SetLastError(0);
    CHECK(!InitOnceBeginInitialize(&io, 0x10u, &pend, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "InitOnceBegin badflag 0x10");
    SetLastError(0);
    CHECK(!InitOnceComplete(&io, INIT_ONCE_CHECK_ONLY, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "InitOnceComplete CHECK_ONLY");

    if (pQMtx) {
        HANDLE m = CreateMutexW(NULL, TRUE, NULL);
        BYTE b[8];
        memset(b, 0xA5, sizeof(b));
        ULONG rl = 0;
        CHECK(pQMtx(m, 0, b, 8, &rl) == 0 && rl == 8, "NtQueryMutant ok");
        CHECK(b[4] == 1 && b[5] == 0 && b[6] == 0xA5 && b[7] == 0xA5, "NtQueryMutant pad preserved: %02x %02x", b[6], b[7]);
        ReleaseMutex(m);
        CloseHandle(m);
    }
    if (pQTmr) {
        HANDLE t = CreateWaitableTimerW(NULL, TRUE, NULL);
        BYTE b[16];
        memset(b, 0xA5, sizeof(b));
        ULONG rl = 0;
        CHECK(pQTmr(t, 0, b, 16, &rl) == 0 && rl == 16, "NtQueryTimer ok");
        CHECK(b[8] == 0 && b[9] == 0xA5 && b[15] == 0xA5, "NtQueryTimer pad preserved");
        CloseHandle(t);
    }
}

int main(void)
{
    test_open_empty_names();
    test_cs_and_cv();
    test_timers();
    test_jobs();
    test_threadpool_and_tq();
    test_keyed_initonce_ntquery();
    if (failures) {
        printf("WAVE_968 FAIL (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_968 OK\n");
    return 0;
}
