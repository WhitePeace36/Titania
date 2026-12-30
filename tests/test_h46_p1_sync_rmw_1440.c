/* Regression test for CoD BOCW Hunt 46 P1 zero-RMW sync/wait fast paths:
 * H45-SIB-10 + H46-RMW-02 (WaitForSingleObject / NtWaitForSingleObject zero-RMW polls & signaled non-consuming),
 * H46-RMW-03 (WaitForMultipleObjects* / NtWaitForMultipleObjects / MsgWaitForMultipleObjects* zero-RMW + wait_core all pre-check),
 * H46-RMW-05 (ResetEvent / NtResetEvent / NtClearEvent / SetEvent / NtSetEvent no-op zero-RMW + Dekker barrier),
 * H46-RMW-06 (TryEnterCriticalSection / EnterCriticalSection / AcquireSRWLockExclusive TTAS),
 * H46-RMW-13 (GetQueueStatus slow-path changed-bit guard). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *PFN_NtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *PFN_NtWaitForMultipleObjects)(ULONG, const HANDLE *, ULONG, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *PFN_NtSetEvent)(HANDLE, LONG *);
typedef NTSTATUS (NTAPI *PFN_NtResetEvent)(HANDLE, LONG *);
typedef NTSTATUS (NTAPI *PFN_NtClearEvent)(HANDLE);

static PFN_NtWaitForSingleObject pNtWaitForSingleObject;
static PFN_NtWaitForMultipleObjects pNtWaitForMultipleObjects;
static PFN_NtSetEvent pNtSetEvent;
static PFN_NtResetEvent pNtResetEvent;
static PFN_NtClearEvent pNtClearEvent;

static int g_fail = 0;
#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* 1. Happening-before visibility on zero-RMW manual-reset event & thread exit */
static volatile LONG g_hb_payload = 0;
static volatile LONG g_hb_tag = 0;
static volatile LONG g_hb_stop = 0;
static HANDLE g_hb_ev;

static DWORD WINAPI hb_consumer_thread(LPVOID arg)
{
    int mode = (int)(intptr_t)arg;
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    for (int iter = 1; iter <= 400; iter++) {
        for (;;) {
            DWORD r;
            if (mode == 0) r = WaitForSingleObject(g_hb_ev, 0);
            else if (mode == 1) r = (DWORD)pNtWaitForSingleObject(g_hb_ev, FALSE, &zero);
            else r = WaitForSingleObject(g_hb_ev, INFINITE);
            if (r == WAIT_OBJECT_0) {
                LONG tag = g_hb_tag;
                LONG val = g_hb_payload;
                if (tag >= iter) {
                    /* the producer may publish the next payload between the two loads: val belongs to tag or later */
                    if (val < tag * 7 + 3 || (val - 3) % 7 != 0) {
                        fprintf(stderr, "FAIL hb visibility mode=%d tag=%ld val=%ld\n", mode, (long)tag, (long)val);
                        InterlockedIncrement((volatile LONG *)&g_fail);
                    }
                    break;
                }
            }
            if (InterlockedCompareExchange(&g_hb_stop, 0, 0)) return 0;
            Sleep(0);
        }
    }
    return 0;
}

static void test_happens_before(void)
{
    g_hb_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_hb_ev != NULL, "CreateEventW hb");
    HANDLE ths[3];
    for (int i = 0; i < 3; i++) {
        ths[i] = CreateThread(NULL, 0, hb_consumer_thread, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread hb %d", i);
    }
    for (int iter = 1; iter <= 400; iter++) {
        ResetEvent(g_hb_ev);
        /* Idempotent second ResetEvent hits zero-RMW fast path */
        CHECK(ResetEvent(g_hb_ev), "ResetEvent idempotent");
        g_hb_payload = iter * 7 + 3;
        g_hb_tag = iter;
        CHECK(SetEvent(g_hb_ev), "SetEvent");
        /* Idempotent second SetEvent hits zero-RMW Dekker fast path */
        CHECK(SetEvent(g_hb_ev), "SetEvent idempotent");
        if ((iter & 15) == 0) Sleep(1);
    }
    InterlockedExchange(&g_hb_stop, 1);
    SetEvent(g_hb_ev);
    CHECK(WaitForMultipleObjects(3, ths, TRUE, 10000) == WAIT_OBJECT_0, "hb join");
    for (int i = 0; i < 3; i++) CloseHandle(ths[i]);
    CloseHandle(g_hb_ev);
}

/* 2. All local type-stable object types: timeout==0 & signaled non-consuming */
static volatile LONG g_exit_thread_data = 0;
static DWORD WINAPI quick_exit_thread(LPVOID arg)
{
    HANDLE gate = (HANDLE)arg;
    WaitForSingleObject(gate, 5000);
    g_exit_thread_data = 0x13572468;
    return 77;
}

static DWORD WINAPI mutex_holder_thread(LPVOID arg)
{
    HANDLE *hs = (HANDLE *)arg; /* hs[0]=mutex, hs[1]=acquired_ev, hs[2]=release_ev */
    if (WaitForSingleObject(hs[0], 5000) != WAIT_OBJECT_0) return 1;
    SetEvent(hs[1]);
    WaitForSingleObject(hs[2], 5000);
    ReleaseMutex(hs[0]);
    return 0;
}

static void test_local_object_types(void)
{
    LARGE_INTEGER zero; zero.QuadPart = 0;
    LARGE_INTEGER neg;  neg.QuadPart = -10000000LL; /* 1s relative */

    /* Manual-reset event */
    HANDLE mev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(WaitForSingleObject(mev, 0) == WAIT_TIMEOUT, "mev unsig WFSO(0)");
    CHECK(pNtWaitForSingleObject(mev, FALSE, &zero) == 0x102 /* STATUS_TIMEOUT */, "mev unsig NtWFSO(0)");
    SetEvent(mev);
    CHECK(WaitForSingleObject(mev, 0) == WAIT_OBJECT_0, "mev sig WFSO(0)");
    CHECK(WaitForSingleObject(mev, INFINITE) == WAIT_OBJECT_0, "mev sig WFSO(INF)");
    CHECK(pNtWaitForSingleObject(mev, FALSE, NULL) == 0, "mev sig NtWFSO(NULL)");
    CHECK(pNtWaitForSingleObject(mev, FALSE, &neg) == 0, "mev sig NtWFSO(neg)");
    CHECK(WaitForSingleObject(mev, 0) == WAIT_OBJECT_0, "mev still sig");
    CloseHandle(mev);

    /* Auto-reset event: must still consume! */
    HANDLE aev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(WaitForSingleObject(aev, 0) == WAIT_TIMEOUT, "aev unsig");
    SetEvent(aev);
    CHECK(WaitForSingleObject(aev, 0) == WAIT_OBJECT_0, "aev consume 1");
    CHECK(WaitForSingleObject(aev, 0) == WAIT_TIMEOUT, "aev consumed");
    SetEvent(aev);
    CHECK(pNtWaitForSingleObject(aev, FALSE, &zero) == 0, "aev Nt consume 1");
    CHECK(pNtWaitForSingleObject(aev, FALSE, &zero) == 0x102, "aev Nt consumed");
    CloseHandle(aev);

    /* Semaphore */
    HANDLE sem = CreateSemaphoreW(NULL, 0, 4, NULL);
    CHECK(WaitForSingleObject(sem, 0) == WAIT_TIMEOUT, "sem 0 WFSO");
    CHECK(pNtWaitForSingleObject(sem, FALSE, &zero) == 0x102, "sem 0 NtWFSO");
    ReleaseSemaphore(sem, 1, NULL);
    CHECK(WaitForSingleObject(sem, 0) == WAIT_OBJECT_0, "sem 1 consume");
    CHECK(WaitForSingleObject(sem, 0) == WAIT_TIMEOUT, "sem drained");
    CloseHandle(sem);

    /* Mutex: owned by other -> TIMEOUT, owned by self -> OBJECT_0 */
    HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
    HANDLE acq = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE rel = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE margs[3] = { mtx, acq, rel };
    HANDLE mth = CreateThread(NULL, 0, mutex_holder_thread, margs, 0, NULL);
    CHECK(WaitForSingleObject(acq, 5000) == WAIT_OBJECT_0, "mtx holder acquired");
    CHECK(WaitForSingleObject(mtx, 0) == WAIT_TIMEOUT, "mtx other-owned WFSO(0)");
    CHECK(pNtWaitForSingleObject(mtx, FALSE, &zero) == 0x102, "mtx other-owned NtWFSO(0)");
    SetEvent(rel);
    CHECK(WaitForSingleObject(mth, 5000) == WAIT_OBJECT_0, "mtx holder exit");
    CloseHandle(mth);
    CHECK(WaitForSingleObject(mtx, 0) == WAIT_OBJECT_0, "mtx free acquire");
    CHECK(WaitForSingleObject(mtx, 0) == WAIT_OBJECT_0, "mtx self-recursive acquire");
    CHECK(ReleaseMutex(mtx) && ReleaseMutex(mtx), "mtx release x2");
    CloseHandle(mtx); CloseHandle(acq); CloseHandle(rel);

    /* Waitable timer (manual & auto) */
    HANDLE mtmr = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(WaitForSingleObject(mtmr, 0) == WAIT_TIMEOUT, "mtmr initial unsig");
    LARGE_INTEGER due; due.QuadPart = -10000LL; /* 1ms */
    CHECK(SetWaitableTimer(mtmr, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer manual");
    CHECK(WaitForSingleObject(mtmr, 5000) == WAIT_OBJECT_0, "mtmr fire");
    CHECK(WaitForSingleObject(mtmr, 0) == WAIT_OBJECT_0, "mtmr signaled non-consuming WFSO(0)");
    CHECK(WaitForSingleObject(mtmr, INFINITE) == WAIT_OBJECT_0, "mtmr signaled non-consuming WFSO(INF)");
    CHECK(pNtWaitForSingleObject(mtmr, FALSE, &zero) == 0, "mtmr signaled NtWFSO(0)");
    CloseHandle(mtmr);

    HANDLE atmr = CreateWaitableTimerW(NULL, FALSE, NULL);
    CHECK(WaitForSingleObject(atmr, 0) == WAIT_TIMEOUT, "atmr initial unsig");
    CHECK(SetWaitableTimer(atmr, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer auto");
    CHECK(WaitForSingleObject(atmr, 5000) == WAIT_OBJECT_0, "atmr fire consume");
    CHECK(WaitForSingleObject(atmr, 0) == WAIT_TIMEOUT, "atmr consumed");
    CloseHandle(atmr);

    /* Thread object: running -> TIMEOUT, exited -> OBJECT_0 + visibility */
    HANDLE gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE tth = CreateThread(NULL, 0, quick_exit_thread, gate, 0, NULL);
    CHECK(WaitForSingleObject(tth, 0) == WAIT_TIMEOUT, "thread running WFSO(0)");
    CHECK(pNtWaitForSingleObject(tth, FALSE, &zero) == 0x102, "thread running NtWFSO(0)");
    SetEvent(gate);
    CHECK(WaitForSingleObject(tth, 5000) == WAIT_OBJECT_0, "thread exit");
    CHECK(WaitForSingleObject(tth, 0) == WAIT_OBJECT_0, "thread exited WFSO(0)");
    CHECK(WaitForSingleObject(tth, INFINITE) == WAIT_OBJECT_0, "thread exited WFSO(INF)");
    CHECK(pNtWaitForSingleObject(tth, FALSE, &zero) == 0, "thread exited NtWFSO(0)");
    CHECK(g_exit_thread_data == 0x13572468, "thread exited write visibility");
    CloseHandle(tth);
    CloseHandle(gate);

    /* Process pseudo-handle & real handle to live process */
    CHECK(WaitForSingleObject(GetCurrentProcess(), 0) == WAIT_TIMEOUT, "pseudo -1 WFSO(0)");
    HANDLE hself = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    CHECK(hself != NULL, "OpenProcess self");
    if (hself) {
        CHECK(WaitForSingleObject(hself, 0) == WAIT_TIMEOUT, "live proc WFSO(0)");
        CloseHandle(hself);
    }

    /* IOCP handle: empty -> TIMEOUT, queued -> OBJECT_0 non-consuming */
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (iocp) {
        CHECK(WaitForSingleObject(iocp, 0) == WAIT_TIMEOUT, "iocp empty WFSO(0)");
        CHECK(pNtWaitForSingleObject(iocp, FALSE, &zero) == 0x102, "iocp empty NtWFSO(0)");
        CHECK(PostQueuedCompletionStatus(iocp, 123, 0x456, NULL), "PQCS");
        CHECK(WaitForSingleObject(iocp, 0) == WAIT_OBJECT_0, "iocp queued WFSO(0)");
        CHECK(WaitForSingleObject(iocp, INFINITE) == WAIT_OBJECT_0, "iocp queued WFSO(INF)");
        CHECK(pNtWaitForSingleObject(iocp, FALSE, &zero) == 0, "iocp queued NtWFSO(0)");
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 0) && bytes == 123 && key == 0x456, "iocp packet preserved");
        CHECK(WaitForSingleObject(iocp, 0) == WAIT_TIMEOUT, "iocp drained WFSO(0)");
        CloseHandle(iocp);
    }
}

/* 3. Access rights, NtResetEvent/NtSetEvent prev-state parity, probe order, WFMO errors & WaitAll atomicity */
static HANDLE g_atom_ev[2];
static volatile LONG g_atom_stop = 0;
static DWORD WINAPI waitall_toggler(LPVOID unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_atom_stop, 0, 0)) {
        SetEvent(g_atom_ev[0]);
        ResetEvent(g_atom_ev[0]);
        SetEvent(g_atom_ev[1]);
        ResetEvent(g_atom_ev[1]);
    }
    return 0;
}

static void test_parity_and_errors(void)
{
    LARGE_INTEGER zero; zero.QuadPart = 0;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE h_nosync = NULL, h_nomod = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &h_nosync, EVENT_MODIFY_STATE, FALSE, 0), "dup nosync");
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &h_nomod, SYNCHRONIZE, FALSE, 0), "dup nomod");

    /* SYNCHRONIZE access checks on zero-RMW fast paths */
    SetLastError(0);
    CHECK(WaitForSingleObject(h_nosync, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED, "WFSO nosync");
    CHECK(pNtWaitForSingleObject(h_nosync, FALSE, &zero) == (NTSTATUS)0xC0000022, "NtWFSO nosync");
    HANDLE arr_acc[2] = { ev2, h_nosync };
    SetLastError(0);
    CHECK(WaitForMultipleObjects(2, arr_acc, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED, "WFMO any nosync");
    SetLastError(0);
    CHECK(WaitForMultipleObjects(2, arr_acc, TRUE, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED, "WFMO all nosync");
    CHECK(pNtWaitForMultipleObjects(2, arr_acc, 1 /* WaitAny */, FALSE, &zero) == (NTSTATUS)0xC0000022, "NtWFMO any nosync");
    CHECK(pNtWaitForMultipleObjects(2, arr_acc, 0 /* WaitAll */, FALSE, &zero) == (NTSTATUS)0xC0000022, "NtWFMO all nosync");

    /* EVENT_MODIFY_STATE access checks on zero-RMW ResetEvent/SetEvent fast paths (even when no-op!) */
    SetLastError(0);
    CHECK(!ResetEvent(h_nomod) && GetLastError() == ERROR_ACCESS_DENIED, "ResetEvent nomod unsig");
    CHECK(pNtResetEvent(h_nomod, NULL) == (NTSTATUS)0xC0000022, "NtResetEvent nomod unsig");
    CHECK(pNtClearEvent(h_nomod) == (NTSTATUS)0xC0000022, "NtClearEvent nomod unsig");
    SetEvent(ev);
    SetLastError(0);
    CHECK(!SetEvent(h_nomod) && GetLastError() == ERROR_ACCESS_DENIED, "SetEvent nomod sig");
    CHECK(pNtSetEvent(h_nomod, NULL) == (NTSTATUS)0xC0000022, "NtSetEvent nomod sig");
    ResetEvent(ev);

    /* NtResetEvent / NtSetEvent / NtClearEvent previous-state parity */
    LONG prev = 99;
    CHECK(pNtResetEvent(ev, &prev) == 0 && prev == 0, "NtResetEvent unsig prev=0 (got %ld)", (long)prev);
    prev = 99;
    CHECK(pNtSetEvent(ev, &prev) == 0 && prev == 0, "NtSetEvent unsig->sig prev=0 (got %ld)", (long)prev);
    prev = 99;
    CHECK(pNtSetEvent(ev, &prev) == 0 && prev == 1, "NtSetEvent sig->sig prev=1 (got %ld)", (long)prev);
    prev = 99;
    CHECK(pNtResetEvent(ev, &prev) == 0 && prev == 1, "NtResetEvent sig->unsig prev=1 (got %ld)", (long)prev);
    prev = 99;
    CHECK(pNtResetEvent(ev, &prev) == 0 && prev == 0, "NtResetEvent unsig->unsig prev=0 (got %ld)", (long)prev);
    CHECK(pNtClearEvent(ev) == 0, "NtClearEvent unsig");
    SetEvent(ev);
    CHECK(pNtClearEvent(ev) == 0 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "NtClearEvent sig->unsig");

    /* Probe-before-handle parity */
    CHECK(pNtWaitForSingleObject((HANDLE)(intptr_t)0x123456, FALSE, (const LARGE_INTEGER *)(intptr_t)0x10) == (NTSTATUS)0xC0000005, "NtWFSO probe before handle");
    CHECK(pNtResetEvent((HANDLE)(intptr_t)0x123456, (LONG *)(intptr_t)0x10) == (NTSTATUS)0xC0000005, "NtResetEvent probe before handle");
    CHECK(pNtSetEvent((HANDLE)(intptr_t)0x123456, (LONG *)(intptr_t)0x10) == (NTSTATUS)0xC0000005, "NtSetEvent probe before handle");

    /* WFMO duplicate handle with bWaitAll=TRUE -> error even on unsignaled/signaled fast path */
    HANDLE dup[2] = { ev, ev };
    SetLastError(0);
    CHECK(WaitForMultipleObjects(2, dup, TRUE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER, "WFMO dup all unsig");
    CHECK(pNtWaitForMultipleObjects(2, dup, 0 /* WaitAll */, FALSE, &zero) == (NTSTATUS)0xC0000030, "NtWFMO dup all unsig");
    SetEvent(ev);
    CHECK(pNtWaitForMultipleObjects(2, dup, 0 /* WaitAll */, FALSE, &zero) == (NTSTATUS)0xC0000030, "NtWFMO dup all sig");

    /* WFMO valid signaled handle at [0] + invalid handle at [1] MUST fail (not early-return WAIT_OBJECT_0!) */
    HANDLE bad[2] = { ev, (HANDLE)(intptr_t)0xDEAD00 };
    SetLastError(0);
    CHECK(WaitForMultipleObjects(2, bad, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE, "WFMO sig+invalid fails");
    CHECK(pNtWaitForMultipleObjects(2, bad, 1 /* WaitAny */, FALSE, &zero) == (NTSTATUS)0xC0000008, "NtWFMO sig+invalid fails");

    /* WFMO normal zero-timeout & signaled non-consuming results */
    ResetEvent(ev); ResetEvent(ev2);
    HANDLE pair[2] = { ev, ev2 };
    CHECK(WaitForMultipleObjects(2, pair, FALSE, 0) == WAIT_TIMEOUT, "WFMO any unsig");
    CHECK(WaitForMultipleObjects(2, pair, TRUE, 0) == WAIT_TIMEOUT, "WFMO all unsig");
    CHECK(pNtWaitForMultipleObjects(2, pair, 1, FALSE, &zero) == 0x102, "NtWFMO any unsig");
    CHECK(pNtWaitForMultipleObjects(2, pair, 0, FALSE, &zero) == 0x102, "NtWFMO all unsig");
    SetEvent(ev2);
    CHECK(WaitForMultipleObjects(2, pair, FALSE, 0) == WAIT_OBJECT_0 + 1, "WFMO any [1] sig");
    CHECK(WaitForMultipleObjects(2, pair, FALSE, INFINITE) == WAIT_OBJECT_0 + 1, "WFMO any [1] sig INF");
    CHECK(WaitForMultipleObjects(2, pair, TRUE, 0) == WAIT_TIMEOUT, "WFMO all partial");
    SetEvent(ev);
    CHECK(WaitForMultipleObjects(2, pair, TRUE, 0) == WAIT_OBJECT_0, "WFMO all both sig");
    CHECK(pNtWaitForMultipleObjects(2, pair, 0, FALSE, &zero) == 0, "NtWFMO all both sig");

    /* WFMO WaitAll atomicity stress: e0 and e1 are never simultaneously signaled */
    g_atom_ev[0] = ev; g_atom_ev[1] = ev2;
    ResetEvent(ev); ResetEvent(ev2);
    g_atom_stop = 0;
    HANDLE ath = CreateThread(NULL, 0, waitall_toggler, NULL, 0, NULL);
    for (int i = 0; i < 4000; i++) {
        DWORD r = WaitForMultipleObjects(2, g_atom_ev, TRUE, 0);
        if (r != WAIT_TIMEOUT) {
            CHECK(0, "WFMO WaitAll violated atomicity: r=%lu", (unsigned long)r);
            break;
        }
    }
    InterlockedExchange(&g_atom_stop, 1);
    WaitForSingleObject(ath, 5000);
    CloseHandle(ath);

    CloseHandle(h_nosync);
    CloseHandle(h_nomod);
    CloseHandle(ev);
    CloseHandle(ev2);
}

/* 4. Concurrent SetEvent/ResetEvent waiter wakeup stress (Dekker check) */
static HANDLE g_dk_ev, g_dk_ack;
static volatile LONG g_dk_stop = 0;
static DWORD WINAPI dekker_waiter(LPVOID unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_dk_stop, 0, 0)) {
        DWORD r = WaitForSingleObject(g_dk_ev, 5000);
        if (r != WAIT_OBJECT_0) {
            fprintf(stderr, "FAIL dekker waiter timed out r=%lu\n", (unsigned long)r);
            InterlockedIncrement((volatile LONG *)&g_fail);
            return 1;
        }
        SetEvent(g_dk_ack);
    }
    return 0;
}

static void test_dekker_wakeup(void)
{
    g_dk_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_dk_ack = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_dk_stop = 0;
    HANDLE wth = CreateThread(NULL, 0, dekker_waiter, NULL, 0, NULL);
    for (int i = 0; i < 500; i++) {
        ResetEvent(g_dk_ev);
        ResetEvent(g_dk_ev); /* no-op fast path */
        SetEvent(g_dk_ev);
        SetEvent(g_dk_ev);   /* no-op fast path with Dekker fence */
        CHECK(WaitForSingleObject(g_dk_ack, 5000) == WAIT_OBJECT_0, "dekker ack %d", i);
    }
    InterlockedExchange(&g_dk_stop, 1);
    SetEvent(g_dk_ev);
    CHECK(WaitForSingleObject(wth, 5000) == WAIT_OBJECT_0, "dekker join");
    CloseHandle(wth);
    CloseHandle(g_dk_ev);
    CloseHandle(g_dk_ack);
}

/* 5. Handle close/reuse racing with WFSO(0) / WFMO(0) / ResetEvent / SetEvent */
static HANDLE volatile g_race_hs[8];
static volatile LONG g_race_stop = 0;

static DWORD WINAPI race_churn_thread(LPVOID arg)
{
    int base = (int)(intptr_t)arg;
    for (int i = 0; i < 1500; i++) {
        int slot = base + (i & 3);
        HANDLE nh;
        switch ((i + base) % 3) {
        case 0: nh = CreateEventW(NULL, (i & 4) != 0, (i & 8) != 0, NULL); break;
        case 1: nh = CreateSemaphoreW(NULL, 0, 2, NULL); break;
        default: nh = CreateMutexW(NULL, (i & 4) != 0, NULL); break;
        }
        HANDLE old = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_race_hs[slot], nh);
        if (old) CloseHandle(old);
    }
    return 0;
}

static DWORD WINAPI race_poll_thread(LPVOID unused)
{
    (void)unused;
    LARGE_INTEGER zero; zero.QuadPart = 0;
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0)) {
        HANDLE snap[4];
        for (int i = 0; i < 4; i++) {
            HANDLE h = g_race_hs[i];
            snap[i] = h;
            if (!h) continue;
            DWORD r = WaitForSingleObject(h, 0);
            if (r != WAIT_OBJECT_0 && r != WAIT_TIMEOUT && r != WAIT_FAILED && r != WAIT_ABANDONED_0) {
                fprintf(stderr, "FAIL race WFSO invalid r=%lu\n", (unsigned long)r);
                InterlockedIncrement((volatile LONG *)&g_fail);
                return 1;
            }
            NTSTATUS st = pNtWaitForSingleObject(h, FALSE, &zero);
            if (st != 0 && st != 0x80 && st != 0x102 && st != (NTSTATUS)0xC0000008) {
                fprintf(stderr, "FAIL race NtWFSO invalid st=0x%08lx\n", (unsigned long)st);
                InterlockedIncrement((volatile LONG *)&g_fail);
                return 1;
            }
            ResetEvent(h);
            SetEvent(h);
        }
        if (snap[0] && snap[1]) {
            DWORD mr = WaitForMultipleObjects(2, snap, FALSE, 0);
            if (mr != WAIT_OBJECT_0 && mr != WAIT_OBJECT_0 + 1 && mr != WAIT_TIMEOUT && mr != WAIT_FAILED &&
                mr != WAIT_ABANDONED_0 && mr != WAIT_ABANDONED_0 + 1) {
                fprintf(stderr, "FAIL race WFMO invalid mr=%lu\n", (unsigned long)mr);
                InterlockedIncrement((volatile LONG *)&g_fail);
                return 1;
            }
        }
    }
    return 0;
}

static void test_handle_close_reuse_race(void)
{
    for (int i = 0; i < 8; i++) g_race_hs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_race_stop = 0;
    HANDLE p1 = CreateThread(NULL, 0, race_poll_thread, NULL, 0, NULL);
    HANDLE p2 = CreateThread(NULL, 0, race_poll_thread, NULL, 0, NULL);
    HANDLE c1 = CreateThread(NULL, 0, race_churn_thread, (LPVOID)0, 0, NULL);
    HANDLE c2 = CreateThread(NULL, 0, race_churn_thread, (LPVOID)4, 0, NULL);
    CHECK(WaitForSingleObject(c1, 10000) == WAIT_OBJECT_0, "race churn 1");
    CHECK(WaitForSingleObject(c2, 10000) == WAIT_OBJECT_0, "race churn 2");
    InterlockedExchange(&g_race_stop, 1);
    CHECK(WaitForSingleObject(p1, 10000) == WAIT_OBJECT_0, "race poll 1");
    CHECK(WaitForSingleObject(p2, 10000) == WAIT_OBJECT_0, "race poll 2");
    CloseHandle(p1); CloseHandle(p2); CloseHandle(c1); CloseHandle(c2);
    for (int i = 0; i < 8; i++) {
        HANDLE h = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_race_hs[i], NULL);
        if (h) CloseHandle(h);
    }
}

/* 6. MsgWaitForMultipleObjects(Ex) (n>0, ms==0 + blocking wake) & GetQueueStatus (H46-RMW-03, H46-RMW-13) */
static DWORD g_msg_tid;
static DWORD WINAPI msg_poster_thread(LPVOID unused)
{
    (void)unused;
    Sleep(25);
    PostThreadMessageW(g_msg_tid, WM_USER + 7, 1, 2);
    return 0;
}

static void test_msgwait_and_queuestatus(void)
{
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); /* materialize queue */
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}

    HANDLE evs[2] = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    CHECK(MsgWaitForMultipleObjects(2, evs, FALSE, 0, QS_ALLINPUT) == WAIT_TIMEOUT, "MWMO(2,0) empty");
    CHECK(MsgWaitForMultipleObjectsEx(2, evs, 0, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT, "MWMOEx(2,0,avail) empty");
    SetEvent(evs[1]);
    CHECK(MsgWaitForMultipleObjects(2, evs, FALSE, 0, QS_ALLINPUT) == WAIT_OBJECT_0 + 1, "MWMO(2,0) ev[1]");
    CHECK(MsgWaitForMultipleObjects(2, evs, TRUE, 0, QS_ALLINPUT) == WAIT_TIMEOUT, "MWMO(2,all,0) unsig+empty");

    /* Post message: reported before signaled object for !all; also test GetQueueStatus slow-path guard */
    g_msg_tid = GetCurrentThreadId();
    CHECK(PostThreadMessageW(g_msg_tid, WM_USER + 5, 0, 0), "PostThreadMessageW");
    CHECK(MsgWaitForMultipleObjects(2, evs, FALSE, 0, QS_POSTMESSAGE) == WAIT_OBJECT_0 + 2, "MWMO(2,0) msg before ev");
    CHECK(MsgWaitForMultipleObjects(2, evs, TRUE, 0, QS_POSTMESSAGE) == WAIT_TIMEOUT, "MWMO(2,all,0) ev[0] unsig");
    SetEvent(evs[0]);
    CHECK(MsgWaitForMultipleObjectsEx(2, evs, 0, QS_POSTMESSAGE, MWMO_WAITALL | MWMO_INPUTAVAILABLE) == WAIT_OBJECT_0, "MWMO(2,all,0) all+msg");

    DWORD qs1 = GetQueueStatus(QS_POSTMESSAGE);
    CHECK((HIWORD(qs1) & QS_POSTMESSAGE) && (LOWORD(qs1) & QS_POSTMESSAGE), "GetQueueStatus 1st=0x%08lx", (unsigned long)qs1);
    /* Second call: message still in queue (hits slow path!), changed bit already 0 (H46-RMW-13 skips fetch_and) */
    DWORD qs2 = GetQueueStatus(QS_POSTMESSAGE);
    CHECK((HIWORD(qs2) & QS_POSTMESSAGE) && (LOWORD(qs2) & QS_POSTMESSAGE) == 0, "GetQueueStatus 2nd=0x%08lx", (unsigned long)qs2);
    DWORD qs3 = GetQueueStatus(QS_KEY);
    CHECK(qs3 == 0, "GetQueueStatus QS_KEY=0x%08lx", (unsigned long)qs3);
    CHECK(PeekMessageW(&m, NULL, 0, 0, PM_REMOVE) && m.message == WM_USER + 5, "PeekMessage drain");
    CHECK(GetQueueStatus(QS_POSTMESSAGE) == 0, "GetQueueStatus drained");

    /* Blocking MWMO(1, ms>0) must still wake on PostThreadMessageW (msg_waiting incremented when ms != 0) */
    ResetEvent(evs[0]);
    HANDLE pth = CreateThread(NULL, 0, msg_poster_thread, NULL, 0, NULL);
    DWORD br = MsgWaitForMultipleObjects(1, evs, FALSE, 5000, QS_POSTMESSAGE);
    CHECK(br == WAIT_OBJECT_0 + 1, "MWMO blocking msg wake r=%lu", (unsigned long)br);
    WaitForSingleObject(pth, 5000);
    CloseHandle(pth);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}

    CloseHandle(evs[0]);
    CloseHandle(evs[1]);
}

/* 7. CS & SRWLOCK TTAS contention (H46-RMW-06) */
static CRITICAL_SECTION g_cs;
static SRWLOCK g_srw = SRWLOCK_INIT;
static volatile LONG g_cs_cnt = 0;
static volatile LONG g_srw_cnt = 0;

static DWORD WINAPI lock_stress_thread(LPVOID unused)
{
    (void)unused;
    for (int i = 0; i < 4000; i++) {
        if ((i & 3) == 0) {
            if (TryEnterCriticalSection(&g_cs)) {
                g_cs_cnt++;
                LeaveCriticalSection(&g_cs);
            } else {
                EnterCriticalSection(&g_cs);
                g_cs_cnt++;
                LeaveCriticalSection(&g_cs);
            }
        } else {
            EnterCriticalSection(&g_cs);
            g_cs_cnt++;
            LeaveCriticalSection(&g_cs);
        }
        AcquireSRWLockExclusive(&g_srw);
        g_srw_cnt++;
        ReleaseSRWLockExclusive(&g_srw);
        if ((i & 7) == 0) {
            AcquireSRWLockShared(&g_srw);
            volatile LONG snap = g_srw_cnt;
            (void)snap;
            ReleaseSRWLockShared(&g_srw);
        }
    }
    return 0;
}

static void test_cs_srw_contention(void)
{
    InitializeCriticalSectionAndSpinCount(&g_cs, 200);
    g_cs_cnt = 0;
    g_srw_cnt = 0;
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, lock_stress_thread, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 15000) == WAIT_OBJECT_0, "lock stress join");
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    CHECK(g_cs_cnt == 16000, "cs count=%ld", (long)g_cs_cnt);
    CHECK(g_srw_cnt == 16000, "srw count=%ld", (long)g_srw_cnt);
    DeleteCriticalSection(&g_cs);
}

/* 8. Cross-type ABA stress: TT_OBJ_THREAD vs TT_OBJ_FILE vs TT_OBJ_EVENT recycling the same
 * handle stripe (wrapping the 64-slot FIFO quarantine ring) under concurrent WFSO(h, 0) pollers */
static HANDLE volatile g_aba_hs[8];
static volatile LONG g_aba_stop = 0;

static DWORD WINAPI aba_noop_thread(LPVOID unused)
{
    (void)unused;
    return 0;
}

static DWORD WINAPI aba_churn_thread(LPVOID unused)
{
    (void)unused;
    HANDLE ring[80];
    memset(ring, 0, sizeof ring);
    for (int iter = 0; iter < 600; iter++) {
        HANDLE nh = NULL;
        int kind = iter % 3;
        if (kind == 0) {
            nh = CreateThread(NULL, 0, aba_noop_thread, NULL, 0, NULL);
        } else if (kind == 1) {
            nh = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (nh == INVALID_HANDLE_VALUE) nh = CreateEventW(NULL, FALSE, TRUE, NULL);
        } else {
            nh = CreateEventW(NULL, (iter & 1) != 0, (iter & 2) != 0, NULL);
        }
        int slot = iter & 7;
        HANDLE old = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_aba_hs[slot], nh);
        if (old) CloseHandle(old);
        /* Periodically churn >64 handles to wrap the per-stripe 64-slot quarantine ring */
        if ((iter & 63) == 63) {
            for (int k = 0; k < 72; k++) ring[k] = CreateEventW(NULL, TRUE, FALSE, NULL);
            for (int k = 0; k < 72; k++) { if (ring[k]) CloseHandle(ring[k]); ring[k] = NULL; }
        }
    }
    return 0;
}

static DWORD WINAPI aba_poll_thread(LPVOID unused)
{
    (void)unused;
    LARGE_INTEGER zero; zero.QuadPart = 0;
    while (!InterlockedCompareExchange(&g_aba_stop, 0, 0)) {
        for (int i = 0; i < 8; i++) {
            HANDLE h = g_aba_hs[i];
            if (!h) continue;
            DWORD r = WaitForSingleObject(h, 0);
            if (r != WAIT_OBJECT_0 && r != WAIT_TIMEOUT && r != WAIT_FAILED) {
                fprintf(stderr, "FAIL aba WFSO r=%lu\n", (unsigned long)r);
                InterlockedIncrement((volatile LONG *)&g_fail);
                return 1;
            }
            NTSTATUS st = pNtWaitForSingleObject(h, FALSE, &zero);
            if (st != 0 && st != 0x102 && st != (NTSTATUS)0xC0000008) {
                fprintf(stderr, "FAIL aba NtWFSO st=0x%08lx\n", (unsigned long)st);
                InterlockedIncrement((volatile LONG *)&g_fail);
                return 1;
            }
        }
    }
    return 0;
}

static void test_thread_file_event_aba_stress(void)
{
    for (int i = 0; i < 8; i++) g_aba_hs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_aba_stop = 0;
    HANDLE p1 = CreateThread(NULL, 0, aba_poll_thread, NULL, 0, NULL);
    HANDLE p2 = CreateThread(NULL, 0, aba_poll_thread, NULL, 0, NULL);
    HANDLE c1 = CreateThread(NULL, 0, aba_churn_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(c1, 15000) == WAIT_OBJECT_0, "aba churn join");
    InterlockedExchange(&g_aba_stop, 1);
    CHECK(WaitForSingleObject(p1, 10000) == WAIT_OBJECT_0, "aba poll 1 join");
    CHECK(WaitForSingleObject(p2, 10000) == WAIT_OBJECT_0, "aba poll 2 join");
    CloseHandle(c1); CloseHandle(p1); CloseHandle(p2);
    for (int i = 0; i < 8; i++) {
        HANDLE h = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_aba_hs[i], NULL);
        if (h) CloseHandle(h);
    }
}

/* 9. PulseEvent race stress: (a) woken waiter immediately triggers SetEvent (must NEVER be lost);
 * (b) concurrent WFSO(0) pollers on a pulse-only manual-reset event must see 0 spurious WAIT_OBJECT_0 */
static HANDLE g_pe_ev, g_pe_armed, g_pe_done;
static volatile LONG g_pe_stop = 0;
static volatile LONG g_pe_spurious = 0;
static HANDLE g_pe_only_ev, g_pe_only_armed, g_pe_only_woke;

static DWORD WINAPI pulse_woken_setter(LPVOID unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_pe_stop, 0, 0)) {
        SetEvent(g_pe_armed);
        DWORD r = WaitForSingleObject(g_pe_ev, 5000);
        if (InterlockedCompareExchange(&g_pe_stop, 0, 0)) break;
        if (r != WAIT_OBJECT_0) {
            fprintf(stderr, "FAIL pulse_woken_setter r=%lu\n", (unsigned long)r);
            InterlockedIncrement((volatile LONG *)&g_fail);
            return 1;
        }
        /* Immediately SetEvent on the same manual-reset event while PulseEvent may still be unwinding */
        SetEvent(g_pe_ev);
        SetEvent(g_pe_done);
        WaitForSingleObject(g_pe_armed, 0);
        /* Wait until main resets g_pe_ev before re-arming */
        while (WaitForSingleObject(g_pe_ev, 0) == WAIT_OBJECT_0 && !InterlockedCompareExchange(&g_pe_stop, 0, 0))
            Sleep(0);
    }
    return 0;
}

static DWORD WINAPI pulse_only_waiter(LPVOID unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_pe_stop, 0, 0)) {
        SetEvent(g_pe_only_armed);
        DWORD r = WaitForSingleObject(g_pe_only_ev, 5000);
        if (InterlockedCompareExchange(&g_pe_stop, 0, 0)) break;
        if (r == WAIT_OBJECT_0) SetEvent(g_pe_only_woke);
    }
    return 0;
}

static DWORD WINAPI pulse_only_poller(LPVOID unused)
{
    (void)unused;
    LARGE_INTEGER zero; zero.QuadPart = 0;
    while (!InterlockedCompareExchange(&g_pe_stop, 0, 0)) {
        if (WaitForSingleObject(g_pe_only_ev, 0) == WAIT_OBJECT_0)
            InterlockedIncrement(&g_pe_spurious);
        if (pNtWaitForSingleObject(g_pe_only_ev, FALSE, &zero) == 0)
            InterlockedIncrement(&g_pe_spurious);
    }
    return 0;
}

static void test_pulse_event_race_stress(void)
{
    /* (a) Woken waiter immediately calls SetEvent(ev) — must never be lost */
    g_pe_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_pe_armed = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_pe_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_pe_stop = 0;
    HANDLE w1 = CreateThread(NULL, 0, pulse_woken_setter, NULL, 0, NULL);
    for (int i = 0; i < 300; i++) {
        CHECK(WaitForSingleObject(g_pe_armed, 5000) == WAIT_OBJECT_0, "pe armed %d", i);
        SwitchToThread();
        /* Pulse until waiter wakes (20ms wait prevents pulsing a second time after waiter already woke) */
        for (int tries = 0; tries < 50; tries++) {
            PulseEvent(g_pe_ev);
            if (WaitForSingleObject(g_pe_done, 20) == WAIT_OBJECT_0) break;
        }
        /* Waiter called SetEvent(g_pe_ev) before SetEvent(g_pe_done): event MUST still be signaled! */
        CHECK(WaitForSingleObject(g_pe_ev, 0) == WAIT_OBJECT_0, "PulseEvent lost woken-waiter SetEvent iter=%d", i);
        ResetEvent(g_pe_ev);
    }
    InterlockedExchange(&g_pe_stop, 1);
    SetEvent(g_pe_ev);
    CHECK(WaitForSingleObject(w1, 5000) == WAIT_OBJECT_0, "pe setter join");
    CloseHandle(w1); CloseHandle(g_pe_ev); CloseHandle(g_pe_armed); CloseHandle(g_pe_done);

    /* (b) Pulse-only manual-reset event: concurrent WFSO(0) pollers must see 0 spurious WAIT_OBJECT_0 */
    g_pe_only_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_pe_only_armed = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_pe_only_woke = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_pe_stop = 0;
    g_pe_spurious = 0;
    HANDLE w2 = CreateThread(NULL, 0, pulse_only_waiter, NULL, 0, NULL);
    HANDLE pol1 = CreateThread(NULL, 0, pulse_only_poller, NULL, 0, NULL);
    HANDLE pol2 = CreateThread(NULL, 0, pulse_only_poller, NULL, 0, NULL);
    for (int i = 0; i < 300; i++) {
        CHECK(WaitForSingleObject(g_pe_only_armed, 5000) == WAIT_OBJECT_0, "pe_only armed %d", i);
        for (int tries = 0; tries < 200; tries++) {
            PulseEvent(g_pe_only_ev);
            if (WaitForSingleObject(g_pe_only_woke, 1) == WAIT_OBJECT_0) break;
        }
    }
    InterlockedExchange(&g_pe_stop, 1);
    PulseEvent(g_pe_only_ev);
    CHECK(WaitForSingleObject(pol1, 5000) == WAIT_OBJECT_0, "pe_only pol1 join");
    CHECK(WaitForSingleObject(pol2, 5000) == WAIT_OBJECT_0, "pe_only pol2 join");
    SetEvent(g_pe_only_ev);
    CHECK(WaitForSingleObject(w2, 5000) == WAIT_OBJECT_0, "pe_only w2 join");
    CHECK(g_pe_spurious == 0, "PulseEvent caused %ld spurious WFSO(0) WAIT_OBJECT_0", (long)g_pe_spurious);
    CloseHandle(w2); CloseHandle(pol1); CloseHandle(pol2);
    CloseHandle(g_pe_only_ev); CloseHandle(g_pe_only_armed); CloseHandle(g_pe_only_woke);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtWaitForSingleObject = (PFN_NtWaitForSingleObject)GetProcAddress(nt, "NtWaitForSingleObject");
    pNtWaitForMultipleObjects = (PFN_NtWaitForMultipleObjects)GetProcAddress(nt, "NtWaitForMultipleObjects");
    pNtSetEvent = (PFN_NtSetEvent)GetProcAddress(nt, "NtSetEvent");
    pNtResetEvent = (PFN_NtResetEvent)GetProcAddress(nt, "NtResetEvent");
    pNtClearEvent = (PFN_NtClearEvent)GetProcAddress(nt, "NtClearEvent");
    CHECK(pNtWaitForSingleObject && pNtWaitForMultipleObjects && pNtSetEvent && pNtResetEvent && pNtClearEvent, "ntdll imports");

    test_happens_before();
    test_local_object_types();
    test_parity_and_errors();
    test_dekker_wakeup();
    test_handle_close_reuse_race();
    test_msgwait_and_queuestatus();
    test_cs_srw_contention();
    test_thread_file_event_aba_stress();
    test_pulse_event_race_stress();

    if (g_fail) {
        fprintf(stderr, "TEST_H46_P1_SYNC_RMW_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P1_SYNC_RMW_1440 OK\n");
    return 0;
}
