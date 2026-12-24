/*
 * Who gets a lock or a wake-up, as recorded on Windows 11 10.0.26100, x64 = x86 (sweep338, suite q1440fair).
 *
 *  - order (YZ-2; q1440.order.*): four threads wait one after another, every single wake-up goes to the one that has waited longest.
 *    Bug: WakeByAddressSingle and WakeConditionVariable woke the newest one first, the oldest could wait for ever.
 *  - turns: the oldest gets one of 2000 wake-ups even while another one is quicker every time (Titania passes it over 1000 times at most).
 *    Bug: it got none.
 *  - locks (q1440.suspended.SRW.*, critical_section.*) and mutex (q1440.suspended.mutex.released): a thread that waits is suspended and
 *    the lock is released: others get it. Bug (YZ-1): no reader got in, and the mutex went to the suspended thread.
 *  - writer (SYOR-2): readers still let a running writer go first while some other thread is stopped.
 *  - resumed: after ResumeThread the thread gets what became free meanwhile, whatever way it waits and wherever it was stopped.
 *  - signals (SYNC-Q1; q1440.susp.*, sweep348, x64 = x86): a suspended waiter takes no signal of an event, a semaphore or a synchronization
 *    timer, whatever way it waits: another waiter gets it, also one that comes later, or a poll. After ResumeThread it waits on and takes the
 *    next one, or what is still there. Bug: the signal went to the suspended thread, everybody else waited until ResumeThread.
 *  - moments: semaphores with several signals, stopped just after the wake-up or on the way into the wait, a time limit that passes
 *    meanwhile, SignalObjectAndWait; processes: the same with a second process.
 *  - bench WHAT N: for measurements (instructions, system calls, throughput), not part of the test.
 *
 * Every step waits for the event itself, 10 s at most; only "still waits" is looked at after a time (100 ms).
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
#define LONG_MS 10000
static int (WINAPI *queued)(HANDLE);   /* TITANIA_TEST_HOOKS: wait-list entries of a thread */

static SRWLOCK locks[32] __attribute__((aligned(256)));   /* two of them, so far apart that the runtime tells them apart (sync.cpp stopped_writers_of) */
#define srw locks[0]
#define other_srw locks[16]
static CRITICAL_SECTION cs;
static CONDITION_VARIABLE cv;
static HANDLE obj, never;

static HANDLE start(LPTHREAD_START_ROUTINE f, int arg)
{
    HANDLE t = CreateThread(NULL, 0, f, (void *)(INT_PTR)arg, 0, NULL);
    if (!t) { printf("FAIL: CreateThread: error %lu\n", GetLastError()); exit(1); }
    return t;
}
/* a thread in a SRW lock or critical section is in no list the hook knows: said that it goes there now, and Linux says that it sleeps */
static volatile LONG going;
static BOOL sleeps(HANDLE t)
{
    char path[64], line[128];
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 <= LONG_MS; Sleep(1)) {
        if (!going) continue;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\status", linux_id(GetThreadId(t)));
        FILE *f = fopen(path, "rb");
        BOOL asleep = FALSE;
        while (f && !asleep && fgets(line, sizeof line, f)) asleep = !strncmp(line, "State:\tS", 8);
        if (f) fclose(f);
        if (asleep) { going = 0; return TRUE; }
    }
    return FALSE;
}
static BOOL wait_queued(HANDLE t)
{
    for (DWORD t0 = GetTickCount(); queued(t) < 1; Sleep(1)) if (GetTickCount() - t0 > LONG_MS) return FALSE;
    return TRUE;
}

/* ---- order ---- */
enum { ADDRESS, CV_SRW, CV_SHARED, CV_CS, SRW, CRITSEC, EVENT, SEMAPHORE, MUTEX, EVENT_MULTIPLE, KINDS };
static const char *const kind_name[] = { "WakeByAddressSingle", "WakeConditionVariable, SRW", "WakeConditionVariable, SRW shared", "WakeConditionVariable, critical section",
    "ReleaseSRWLockExclusive", "LeaveCriticalSection", "SetEvent", "ReleaseSemaphore", "ReleaseMutex", "SetEvent, WaitForMultipleObjects" };
static int kind;
static volatile LONG word, came;
static char order[8];
static void came_back(int me) { order[InterlockedIncrement(&came) - 1] = (char)('1' + me); }

static DWORD WINAPI order_waiter(void *arg)
{
    int me = (int)(INT_PTR)arg;
    LONG zero = 0;
    HANDLE two[2] = { never, obj };
    going = 1;
    switch (kind) {
    case ADDRESS: WaitOnAddress(&word, &zero, sizeof word, INFINITE); came_back(me); break;
    case CV_SRW: AcquireSRWLockExclusive(&srw); SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); came_back(me); ReleaseSRWLockExclusive(&srw); break;
    case CV_SHARED: AcquireSRWLockShared(&srw); SleepConditionVariableSRW(&cv, &srw, INFINITE, CONDITION_VARIABLE_LOCKMODE_SHARED); came_back(me); ReleaseSRWLockShared(&srw); break;
    case CV_CS: EnterCriticalSection(&cs); SleepConditionVariableCS(&cv, &cs, INFINITE); came_back(me); LeaveCriticalSection(&cs); break;
    case SRW: AcquireSRWLockExclusive(&srw); came_back(me); ReleaseSRWLockExclusive(&srw); break;
    case CRITSEC: EnterCriticalSection(&cs); came_back(me); LeaveCriticalSection(&cs); break;
    case MUTEX: WaitForSingleObject(obj, INFINITE); came_back(me); ReleaseMutex(obj); break;
    case EVENT_MULTIPLE: WaitForMultipleObjects(2, two, FALSE, INFINITE); came_back(me); break;
    default: WaitForSingleObject(obj, INFINITE); came_back(me); break;
    }
    return 0;
}
static void wake_one(void)
{
    switch (kind) {
    case ADDRESS: WakeByAddressSingle((void *)&word); break;
    case CV_SRW: case CV_SHARED: case CV_CS: WakeConditionVariable(&cv); break;
    case SEMAPHORE: ReleaseSemaphore(obj, 1, NULL); break;
    default: SetEvent(obj); break;
    }
}
static void test_order(void)
{
    never = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (kind = 0; kind < KINDS; kind++)
        for (int round = 0; round < 10; round++) {
            HANDLE t[4];
            obj = kind == SEMAPHORE ? CreateSemaphoreW(NULL, 0, 9, NULL) : kind == MUTEX ? CreateMutexW(NULL, TRUE, NULL) : CreateEventW(NULL, FALSE, FALSE, NULL);
            came = 0;
            memset(order, 0, sizeof order);
            if (kind == SRW) AcquireSRWLockExclusive(&srw);
            if (kind == CRITSEC) EnterCriticalSection(&cs);
            for (int i = 0; i < 4; i++) {
                t[i] = start(order_waiter, i);
                BOOL waits = (kind == SRW || kind == CRITSEC || wait_queued(t[i])) && sleeps(t[i]);
                CHECK(waits, "%s: thread %d does not wait", kind_name[kind], i + 1);
            }
            if (kind == SRW) ReleaseSRWLockExclusive(&srw);
            else if (kind == CRITSEC) LeaveCriticalSection(&cs);
            else if (kind == MUTEX) ReleaseMutex(obj);
            else for (LONG i = 0; i < 4; i++) {
                CHECK(came == i, "%s: %ld threads came back after %ld wake-ups", kind_name[kind], came, i);
                wake_one();
                for (DWORD t0 = GetTickCount(); came <= i && GetTickCount() - t0 < LONG_MS;) Sleep(0);
            }
            DWORD r = WaitForMultipleObjects(4, t, TRUE, LONG_MS);
            if (r >= WAIT_OBJECT_0 + 4) { printf("FAIL: %s: only %ld threads came back\n", kind_name[kind], came); exit(1); }
            CHECK(!strcmp(order, "1234"), "%s, round %d: %s", kind_name[kind], round + 1, order);
            for (int i = 0; i < 4; i++) CloseHandle(t[i]);
            CloseHandle(obj);
        }
    CloseHandle(never);
}

/* ---- turns: one waits, another one comes back again and again and is still awake when the next wake-up comes ---- */
static volatile LONG over;
static DWORD WINAPI old_waiter(void *arg)
{
    LONG zero = 0;
    going = 1;
    if (arg) { AcquireSRWLockExclusive(&srw); SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); ReleaseSRWLockExclusive(&srw); }
    else WaitOnAddress(&word, &zero, sizeof word, INFINITE);
    return 0;
}
static DWORD WINAPI eager_waiter(void *arg)
{
    LONG zero = 0;
    while (!over) {
        if (arg) { AcquireSRWLockExclusive(&srw); if (!over) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); ReleaseSRWLockExclusive(&srw); }
        else WaitOnAddress(&word, &zero, sizeof word, INFINITE);
        came++;
    }
    return 0;
}
static void test_turns(void)
{
    for (int with_cv = 0; with_cv < 2; with_cv++) {
        over = came = 0;
        HANDLE old = start(old_waiter, with_cv), eager;
        CHECK(wait_queued(old) && sleeps(old), "the first thread does not wait");
        eager = start(eager_waiter, with_cv);
        int wakes = 0;
        for (; wakes < 2000 && WaitForSingleObject(old, 0) == WAIT_TIMEOUT; wakes++) {
            LONG n = came;
            while (queued(eager) < 1) YieldProcessor();
            if (with_cv) WakeConditionVariable(&cv); else WakeByAddressSingle((void *)&word);
            while (came == n && WaitForSingleObject(old, 0) == WAIT_TIMEOUT) YieldProcessor();
        }
        CHECK(wakes < 2000, "%s: the first of two threads still waits after %d wake-ups", with_cv ? "WakeConditionVariable" : "WakeByAddressSingle", wakes);
        AcquireSRWLockExclusive(&srw); over = 1; word = 1; ReleaseSRWLockExclusive(&srw);
        WakeAllConditionVariable(&cv); WakeByAddressAll((void *)&word);
        HANDLE both[2] = { old, eager };
        if (WaitForMultipleObjects(2, both, TRUE, LONG_MS) >= WAIT_OBJECT_0 + 2) { printf("FAIL: the threads do not come back\n"); exit(1); }
        word = 0;
        CloseHandle(old); CloseHandle(eager);
    }
}

/* ---- locks, mutex ---- */
enum { EXCL, SHARED, SECTION, MUTANT };
enum { TRY_SHARED, TRY_EXCL, GET_SHARED, GET_EXCL };
static const char *const op_name[] = { "try shared", "try exclusive", "acquire shared", "acquire exclusive" };
static void take(int k)
{
    if (k == EXCL) AcquireSRWLockExclusive(&srw); else if (k == SHARED) AcquireSRWLockShared(&srw);
    else if (k == SECTION) EnterCriticalSection(&cs); else WaitForSingleObject(obj, INFINITE);
}
static void drop(int k)
{
    if (k == EXCL) ReleaseSRWLockExclusive(&srw); else if (k == SHARED) ReleaseSRWLockShared(&srw);
    else if (k == SECTION) LeaveCriticalSection(&cs); else ReleaseMutex(obj);
}
static DWORD WINAPI holder(void *arg) { going = 1; take((int)(INT_PTR)arg); drop((int)(INT_PTR)arg); return 0; }
static volatile LONG got;   /* 1 yes, -1 no */
static DWORD WINAPI taker(void *arg)
{
    int k = (int)(INT_PTR)arg & 15, op = (int)(INT_PTR)arg >> 4;
    BOOL ok = TRUE;
    if (k <= SHARED) k = op == TRY_SHARED || op == GET_SHARED ? SHARED : EXCL;
    if (op >= GET_SHARED) take(k);
    else ok = k == EXCL ? TryAcquireSRWLockExclusive(&srw) : k == SHARED ? TryAcquireSRWLockShared(&srw) : k == SECTION ? TryEnterCriticalSection(&cs) : WaitForSingleObject(obj, 0) == WAIT_OBJECT_0;
    if (ok) drop(k);
    got = ok ? 1 : -1;
    return 0;
}
static void stop(HANDLE t)
{
    CONTEXT c;
    c.ContextFlags = CONTEXT_INTEGER;
    CHECK(SuspendThread(t) == 0, "error %lu", GetLastError());
    CHECK(GetThreadContext(t, &c), "error %lu", GetLastError());   /* (it stands still now) */
}
/* want: for each op '1' it gets the lock, '0' it is refused, 'w' it waits, '-' does not exist */
static const struct { const char *name; int held, waits; BOOL writer_first, released; const char *want; } rows[] = {
    { "held shared, a writer waits", SHARED, EXCL, FALSE, FALSE, "00ww" },
    { "held shared, a writer waits, released", SHARED, EXCL, FALSE, TRUE, "1111" },
    { "held exclusive, a writer waits", EXCL, EXCL, FALSE, FALSE, "00ww" },
    { "held exclusive, a writer waits, released", EXCL, EXCL, FALSE, TRUE, "1111" },
    { "held exclusive, a reader waits, released", EXCL, SHARED, FALSE, TRUE, "1111" },
    { "held shared, a writer and a reader behind it wait, released", SHARED, SHARED, TRUE, TRUE, "0111" },
    { "critical section, released", SECTION, SECTION, FALSE, TRUE, "-1-1" },
    { "mutex, released", MUTANT, MUTANT, FALSE, TRUE, "-1-1" },
};
static HANDLE start_waiting(int k)
{
    going = 0;
    HANDLE t = start(holder, k);
    CHECK(k == MUTANT ? wait_queued(t) : sleeps(t), "the thread does not wait");
    stop(t);
    return t;
}
static void test_suspended(BOOL mutex)
{
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++)
        for (int op = 0; op < 4; op++) {
            char want = rows[i].want[op];
            if (want == '-' || (rows[i].held == MUTANT) != mutex) continue;
            obj = CreateMutexW(NULL, FALSE, NULL);
            got = 0;
            take(rows[i].held);
            HANDLE first = rows[i].writer_first ? start_waiting(EXCL) : NULL, t = start_waiting(rows[i].waits);
            if (rows[i].released) drop(rows[i].held);
            HANDLE other = start(taker, rows[i].held | op << 4);
            WaitForSingleObject(other, want == 'w' ? 100 : want == '1' ? 2000 : LONG_MS);
            CHECK(got == (want == '1' ? 1 : want == '0' ? -1 : 0), "%s: %s: %s", rows[i].name, op_name[op], got > 0 ? "yes" : got < 0 ? "no" : "waits");
            if (!rows[i].released) drop(rows[i].held);
            ResumeThread(t);
            if (first) ResumeThread(first);
            HANDLE all[3] = { other, t, first };
            DWORD r = WaitForMultipleObjects(first ? 3 : 2, all, TRUE, LONG_MS);
            if (r >= WAIT_OBJECT_0 + 3) { printf("FAIL: %s: %s: not all threads get the lock in the end\n", rows[i].name, op_name[op]); exit(1); }
            CloseHandle(other); CloseHandle(t); if (first) CloseHandle(first);
            CloseHandle(obj);
        }
}

/* a writer that is ended while it waits (YZ-1). Bug: no reader got in any more, for good */
static void test_ended(void)
{
    AcquireSRWLockShared(&srw);
    HANDLE t = start_waiting(EXCL), other;
    CHECK(TerminateThread(t, 7) && WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0, "error %lu", GetLastError());
    ReleaseSRWLockShared(&srw);
    got = 0;
    other = start(taker, SHARED | GET_SHARED << 4);
    if (WaitForSingleObject(other, 2000) != WAIT_OBJECT_0) { printf("FAIL: a reader waits for a writer that has ended\n"); exit(1); }
    CHECK(TryAcquireSRWLockShared(&srw), "a reader is refused for a writer that has ended");
    CloseHandle(t); CloseHandle(other);
    InitializeSRWLock(&srw);   /* (the ended writer stays in it) */
}

/* the same in a call of the runtime that holds a lock of its own: such a thread takes itself apart when it is ended (SYOR-3) */
static LONGLONG (WINAPI *region)(int, DWORD);   /* TITANIA_TEST_HOOKS */
static void WINAPI wait_as_writer(void) { going = 1; AcquireSRWLockExclusive(&srw); }
static DWORD WINAPI writer_in_call(void *arg)
{
    ULONGLONG f = (ULONG_PTR)wait_as_writer;
    (void)arg;
    region(48, (DWORD)f);
    region(54, (DWORD)(f >> 32));   /* calls it under a tt::CallLock */
    return 0;
}
static void test_ended_in_call(void)
{
    going = 0;
    AcquireSRWLockShared(&srw);
    HANDLE t = start(writer_in_call, 0), other;
    CHECK(sleeps(t), "the writer does not wait");
    CHECK(TerminateThread(t, 7) && WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0, "error %lu", GetLastError());
    ReleaseSRWLockShared(&srw);
    got = 0;
    other = start(taker, SHARED | GET_SHARED << 4);
    if (WaitForSingleObject(other, 2000) != WAIT_OBJECT_0) { printf("FAIL: a reader waits for a writer that has ended in a call\n"); exit(1); }
    CloseHandle(t); CloseHandle(other);
    InitializeSRWLock(&srw);
}

/* a stopped thread that has nothing to do with the lock: a reader that comes back at once still lets a running writer go first
 * (SYOR-2: readers passed it, 4 to 50 times instead of once). Compared with the same without such a thread. */
static volatile LONG reads, no_more;
/* right after the release a writer that waits is not awake yet: it has the lock next all the same */
static void try_again(void) { if (TryAcquireSRWLockShared(&srw)) { InterlockedIncrement(&reads); ReleaseSRWLockShared(&srw); } }
static DWORD WINAPI busy_reader(void *arg) { (void)arg; while (!no_more) { AcquireSRWLockShared(&srw); InterlockedIncrement(&reads); Sleep(1); ReleaseSRWLockShared(&srw); try_again(); } return 0; }
static DWORD WINAPI idle(void *arg) { going = 1; if (arg) AcquireSRWLockExclusive(&other_srw); else Sleep(INFINITE); return 0; }
static LONG passed_by(void)   /* reads that begin while the writer waits, in 100 turns */
{
    LONG sum = 0;
    no_more = 0;
    HANDLE t = start(busy_reader, 0);
    for (int i = 0; i < 100; i++) {
        for (LONG n = reads; reads == n;) YieldProcessor();   /* it has the lock now */
        LONG n = reads;
        AcquireSRWLockExclusive(&srw);
        sum += reads - n;
        ReleaseSRWLockExclusive(&srw);
    }
    no_more = 1;
    WaitForSingleObject(t, LONG_MS);
    CloseHandle(t);
    return sum;
}
static void test_running_writer(void)
{
    LONG alone = passed_by(), with;
    AcquireSRWLockExclusive(&other_srw);
    for (int waits = 0; waits < 2; waits++) {   /* it sleeps; it waits as a writer for another lock (SYO2-1) */
        const char *who = waits ? "thread that waits for another lock" : "thread";
        going = 0;
        HANDLE t = start(idle, waits);
        CHECK(sleeps(t), "the idle thread does not sleep");
        stop(t);
        with = passed_by();
        CHECK(with <= 2 * alone + 50, "%ld readers passed a writer in 100 turns next to a suspended %s, %ld without it", with, who, alone);
        TerminateThread(t, 0);
        WaitForSingleObject(t, LONG_MS);
        with = passed_by();
        CHECK(with <= 2 * alone + 50, "%ld readers passed a writer in 100 turns after a suspended %s was ended, %ld before", with, who, alone);
        CloseHandle(t);
    }
}

/* ---- resumed ---- */
static DWORD WINAPI mutex_waiter(void *arg)
{
    HANDLE two[2] = { obj, never };
    DWORD r;
    switch ((int)(INT_PTR)arg) {
    case 0: r = WaitForSingleObject(obj, INFINITE); break;
    case 1: r = WaitForSingleObject(obj, 60000); break;
    case 2: r = WaitForSingleObjectEx(obj, INFINITE, TRUE); break;
    case 3: r = WaitForMultipleObjects(2, two, FALSE, INFINITE); break;
    default: SetEvent(never); r = WaitForMultipleObjects(2, two, TRUE, INFINITE); break;
    }
    if (r == WAIT_OBJECT_0) ReleaseMutex(obj);
    return r;
}
static void test_resumed(void)
{
    never = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int how = 0; how < 5; how++) {
        obj = CreateMutexW(NULL, TRUE, NULL);
        HANDLE t = start(mutex_waiter, how), behind;
        CHECK(wait_queued(t), "way %d: the thread does not wait", how);
        stop(t);
        behind = start(mutex_waiter, 0);
        CHECK(wait_queued(behind), "way %d: the second thread does not wait", how);
        ReleaseMutex(obj);
        DWORD r = WaitForSingleObject(behind, 2000);   /* it does not wait for the suspended one */
        CHECK(r == WAIT_OBJECT_0, "way %d: the thread behind the suspended one: %lu", how, r);
        CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "way %d: it runs", how);
        ResumeThread(t);
        r = WaitForSingleObject(t, LONG_MS);
        if (r != WAIT_OBJECT_0) { printf("FAIL: way %d: the resumed thread does not get the free mutex\n", how); exit(1); }
        CHECK(GetExitCodeThread(t, &r) && r == WAIT_OBJECT_0, "way %d: the wait ended with %lu", how, r);
        CloseHandle(t); CloseHandle(behind); CloseHandle(obj);
    }
    CloseHandle(never);
}

/* stopped when its wait is in the mutex's list and it has not begun to sleep (SYOR-1): it slept for ever */
static BOOL (WINAPI *hold_object)(HANDLE, LONG *, LONG *);   /* TITANIA_TEST_HOOKS */
static LONG held, let_go;
static DWORD WINAPI object_holder(void *arg) { (void)arg; return hold_object(never, &held, &let_go); }
static volatile LONG round_no, round_done;
static DWORD WINAPI round_waiter(void *arg)
{
    for (LONG i = 1; i <= (LONG)(INT_PTR)arg; i++) {
        while (round_no != i) YieldProcessor();
        for (LONG k = i % 401; k; k--) YieldProcessor();
        WaitForSingleObject(obj, INFINITE);
        ReleaseMutex(obj);
        round_done = i;
    }
    return 0;
}
static void test_resumed_early(void)
{
    /* for certain: the second object of the wait is held, so it is in the list of the first one and no further */
    if (!hold_object) { printf("FAIL: TitaniaTestHoldObject is missing\n"); exit(1); }
    obj = CreateMutexW(NULL, TRUE, NULL);
    never = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE h = start(object_holder, 0), t;
    while (!*(volatile LONG *)&held) Sleep(0);
    t = start(mutex_waiter, 3);
    CHECK(wait_queued(t) && wait_queued(never), "the thread does not come to the second object");
    stop(t);
    ReleaseMutex(obj);
    InterlockedExchange(&let_go, 1);
    CHECK(WaitForSingleObject(h, LONG_MS) == WAIT_OBJECT_0, "the holder does not end");
    ResumeThread(t);
    if (WaitForSingleObject(t, LONG_MS) != WAIT_OBJECT_0) { printf("FAIL: suspended while it began to wait: it does not get the free mutex\n"); exit(1); }
    CloseHandle(h); CloseHandle(t); CloseHandle(never);
    /* and anywhere on the way */
    t = start(round_waiter, 3000);
    for (LONG i = 1; i <= 3000; i++) {
        WaitForSingleObject(obj, INFINITE);
        round_no = i;
        stop(t);
        ReleaseMutex(obj);
        ResumeThread(t);
        for (DWORD t0 = GetTickCount(); round_done != i; Sleep(0))
            if (GetTickCount() - t0 > LONG_MS) { printf("FAIL: round %ld: the resumed thread does not get the free mutex\n", i); exit(1); }
    }
    WaitForSingleObject(t, LONG_MS);
    CloseHandle(t); CloseHandle(obj);
}

/* ---- signals ---- */
enum { AUTO, MANUAL, SEMA, TIMER, PULSE, PULSE_MANUAL, SIGNALS };
static const char *const signal_name[] = { "auto-reset event", "manual-reset event", "semaphore", "synchronization timer", "PulseEvent", "PulseEvent, manual-reset" };
enum { SINGLE, LIMITED, ALERTABLE, ANY, ALL, MESSAGES, AND_SIGNAL, WAYS };
static const char *const way_name[] = { "WaitForSingleObject", "with a time limit", "alertable", "WaitForMultipleObjects, any", "all", "MsgWaitForMultipleObjects", "SignalObjectAndWait" };
static HANDLE is_set, spare;
static volatile LONG stay;   /* the thread does not end yet */
static DWORD WINAPI way_waiter(void *arg)
{
    HANDLE any[2] = { obj, never }, all[2] = { obj, is_set };
    DWORD r;
    switch ((int)(INT_PTR)arg) {
    case SINGLE: r = WaitForSingleObject(obj, INFINITE); break;
    case LIMITED: r = WaitForSingleObject(obj, 60000); break;
    case ALERTABLE: r = WaitForSingleObjectEx(obj, INFINITE, TRUE); break;
    case ANY: r = WaitForMultipleObjects(2, any, FALSE, INFINITE); break;
    case ALL: r = WaitForMultipleObjects(2, all, TRUE, INFINITE); break;
    case MESSAGES: r = MsgWaitForMultipleObjects(1, any, FALSE, INFINITE, QS_ALLINPUT); break;
    default: r = SignalObjectAndWait(spare, obj, INFINITE, FALSE); break;
    }
    while (stay) Sleep(0);
    return r;
}
static HANDLE make(int k)
{
    HANDLE h = k == SEMA ? CreateSemaphoreW(NULL, 0, 9, NULL) : k == TIMER ? CreateWaitableTimerW(NULL, FALSE, NULL) : CreateEventW(NULL, k == MANUAL || k == PULSE_MANUAL, FALSE, NULL);
    CHECK(h, "%s: error %lu", signal_name[k], GetLastError());
    return h;
}
static void give(int k)
{
    LARGE_INTEGER now = { .QuadPart = -1 };
    BOOL ok = k == SEMA ? ReleaseSemaphore(obj, 1, NULL) : k == TIMER ? SetWaitableTimer(obj, &now, 0, NULL, NULL, FALSE) : k >= PULSE ? PulseEvent(obj) : SetEvent(obj);
    CHECK(ok, "%s: error %lu", signal_name[k], GetLastError());
}
static HANDLE start_way(int way) { HANDLE t = start(way_waiter, way); CHECK(wait_queued(t), "%s: the thread does not wait", way_name[way]); return t; }
static BOOL takes(HANDLE t)   /* its wait ends, with this object */
{
    DWORD r = WAIT_FAILED;
    return WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &r) && r == WAIT_OBJECT_0;
}
static DWORD poll(int k) { return WaitForSingleObject(obj, k == TIMER ? 2000 : 0); }   /* (a timer comes when it is due) */
static BOOL signals_row(int k, int way, int what)   /* false: the rest of this kind would only wait for its time limits */
{
    static const char *const what_name[] = { "a poll", "one that waits behind it", "one that comes later", "nobody else" };
    LONG before = fails;
#define ROW(c, text) CHECK(c, "%s, %s, %s: %s", signal_name[k], way_name[way], what_name[what], text)
    obj = make(k);
    HANDLE t = start_way(way), other = NULL;
    if (what == 1) other = start_way(way);
    stop(t);
    give(k);
    if (what == 0) ROW(poll(k) == (k >= PULSE ? WAIT_TIMEOUT : WAIT_OBJECT_0), "the poll");
    if (what == 2) other = start(way_waiter, way);
    if (other) ROW(takes(other), "the other thread waits for the suspended one");
    if (fails != before) return FALSE;
    ResumeThread(t);
    if (k != MANUAL && (what < 3 || k >= PULSE)) {   /* taken, or gone */
        ROW(WaitForSingleObject(t, 10) == WAIT_TIMEOUT, "its wait ended after ResumeThread");
        give(k);
        ROW(takes(t), "it does not get the next signal");
    } else ROW(takes(t), "it does not get what is still there");
    if (fails != before) return FALSE;
    ROW(WaitForSingleObject(obj, 0) == (k == MANUAL ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "one signal for two");
    CloseHandle(t); if (other) CloseHandle(other);
    CloseHandle(obj);
    return TRUE;
}
static void signals_begin(void)
{
    never = CreateEventW(NULL, TRUE, FALSE, NULL); is_set = CreateEventW(NULL, TRUE, TRUE, NULL); spare = CreateEventW(NULL, TRUE, FALSE, NULL);
}
static void test_signals(void)
{
    signals_begin();
    for (int k = 0; k < SIGNALS; k++) {
        BOOL on = TRUE;
        for (int way = 0; way < WAYS && on; way++) for (int what = 0; what < 4 && on; what++) if (what != 2 || k < PULSE) on = signals_row(k, way, what);
    }
}
static double now_ms(void) { LARGE_INTEGER q, f; QueryPerformanceCounter(&q); QueryPerformanceFrequency(&f); return (double)q.QuadPart * 1000 / (double)f.QuadPart; }
static volatile LONG returned;
static volatile double returned_at;
static DWORD WINAPI limited_waiter(void *ms) { DWORD r = WaitForSingleObject(obj, (DWORD)(INT_PTR)ms); returned_at = now_ms(); returned = 1; while (stay) Sleep(0); return r; }
static DWORD WINAPI signal_rounds(void *arg)
{
    for (LONG i = 1; i <= (LONG)(INT_PTR)arg; i++) {
        while (round_no != i) YieldProcessor();
        WaitForSingleObject(obj, INFINITE);
        round_done = i;
    }
    return 0;
}
/* several objects, two of them signalled while the waiter is suspended, in either order: it looks again when it goes on and takes the lowest
 * index, the other object stays signalled. (Inferred from q1440.susp.*; SW2-1, SW2-2: the timer or the thread won, before that: whichever
 * came first) */
static HANDLE several[3];
static DWORD WINAPI several_waiter(void *arg) { (void)arg; return WaitForMultipleObjects(3, several, FALSE, INFINITE); }
static DWORD WINAPI ends_on(void *ev) { return WaitForSingleObject(ev, INFINITE); }
static void set_timer(HANDLE t, double ms) { LARGE_INTEGER due = { .QuadPart = -(LONGLONG)(ms * 10000) - 1 }; CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE), "error %lu", GetLastError()); }
static void test_lowest(void)
{
    enum { ASLEEP, ON_THE_WAY, LISTED, THREAD, SECONDS };
    static const char *const second_name[] = { "its own timer, asleep", "its own timer, on the way into the wait", "a manual-reset timer", "a thread" };
    for (int k = 0; k < SECONDS; k++) for (int event_first = 0; event_first < 2; event_first++) for (double ms = 30;; ms *= 2) {
        HANDLE end = CreateEventW(NULL, TRUE, FALSE, NULL), h = NULL, second, t;
        second = k == THREAD ? CreateThread(NULL, 0, ends_on, end, 0, NULL) : CreateWaitableTimerW(NULL, k == LISTED, NULL);
        several[0] = CreateEventW(NULL, FALSE, FALSE, NULL); several[1] = second; several[2] = never;
        if (k == ON_THE_WAY) { held = let_go = 0; h = start(object_holder, 0); while (!*(volatile LONG *)&held) Sleep(0); }
        double first = now_ms();
        if (k <= ON_THE_WAY) set_timer(second, ms);
        t = start(several_waiter, 0);
        while (queued(t) < (h ? 2 : 3) && WaitForSingleObject(t, 0)) SwitchToThread();   /* (a busy computer: it may have come back) */
        if (k == ASLEEP) Sleep((DWORD)(ms / 2));
        if (WaitForSingleObject(t, 0)) stop(t);
        BOOL in_time = k > ON_THE_WAY || now_ms() - first < ms;
        InterlockedExchange(&let_go, 1);
        if (event_first) SetEvent(several[0]);
        if (k == THREAD) SetEvent(end); else if (k == LISTED) set_timer(second, 0);
        if (k <= ON_THE_WAY) while (now_ms() - first < ms + 2) Sleep(1);   /* (not looked at: that would make it expire) */
        else CHECK(WaitForSingleObject(second, 2000) == WAIT_OBJECT_0, "%s does not come", second_name[k]);
        if (!event_first) SetEvent(several[0]);
        ResumeThread(t);
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "%s: the wait does not end", second_name[k]);
        if (in_time) {   /* (else the timer was there before the stop, and won) */
            DWORD r = WAIT_FAILED;
            GetExitCodeThread(t, &r);
            CHECK(r == WAIT_OBJECT_0, "an event%s, %s: index %lu", event_first ? " first" : "", second_name[k], r);
            CHECK(WaitForSingleObject(several[0], 0) == WAIT_TIMEOUT, "%s: the event is still set", second_name[k]);
            CHECK(WaitForSingleObject(second, 0) == WAIT_OBJECT_0, "%s: its signal is lost", second_name[k]);
        }
        if (h) { WaitForSingleObject(h, LONG_MS); CloseHandle(h); }
        CloseHandle(t); CloseHandle(second); CloseHandle(several[0]); CloseHandle(end);
        if (in_time) break;
    }
}
static void test_moments(void)
{
    HANDLE t, b, c;
    DWORD r;
    signals_begin();
    /* two and three signals of a semaphore, three waiters, the first one is suspended */
    for (int n = 2; n <= 3; n++) {
        obj = make(SEMA); t = start_way(SINGLE); b = start_way(SINGLE); c = start_way(ANY);
        stop(t);
        CHECK(ReleaseSemaphore(obj, n, NULL), "error %lu", GetLastError());
        CHECK(takes(b) && takes(c), "%d signals: not for the two that run", n);
        ResumeThread(t);
        if (n == 2) { CHECK(WaitForSingleObject(t, 10) == WAIT_TIMEOUT, "a third thread got one of two signals"); give(SEMA); }
        CHECK(takes(t), "%d signals: the resumed one", n);
        CHECK(poll(SEMA) == WAIT_TIMEOUT, "a signal too many");
        CloseHandle(t); CloseHandle(b); CloseHandle(c); CloseHandle(obj);
    }
    /* suspended after the signal: it was given to it already */
    for (int k = 0; k < SIGNALS; k++) if (k != TIMER) {
        obj = make(k); stay = 1; t = start_way(SINGLE);
        give(k); stop(t);
        CHECK(poll(k) == (k == MANUAL ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "%s: given twice", signal_name[k]);
        ResumeThread(t); stay = 0;
        CHECK(takes(t), "%s: suspended after the signal, which is lost", signal_name[k]);
        CloseHandle(t); CloseHandle(obj);
    }
    /* suspended when its wait is in the object's list and goes no further */
    if (!hold_object) { printf("FAIL: TitaniaTestHoldObject is missing\n"); exit(1); }
    for (int k = 0; k < PULSE; k++) {
        obj = make(k); held = let_go = 0;
        b = start(object_holder, 0);
        while (!*(volatile LONG *)&held) Sleep(0);
        t = start_way(ANY);
        stop(t);
        give(k);
        InterlockedExchange(&let_go, 1);
        WaitForSingleObject(b, LONG_MS);
        ResumeThread(t);
        CHECK(takes(t), "%s: suspended while it began to wait: it does not get the signal", signal_name[k]);
        CloseHandle(t); CloseHandle(b); CloseHandle(obj);
    }
    /* its time is over while it is suspended: the signal is for it or stays there, and without one it is a timeout. (Suspended only after
     * its wait had returned, on a busy computer: the same holds, and once more with more time) */
    for (int with = 0, in_time; with < 2; with++) for (int ms = 20;; ms *= 2) {
        obj = make(AUTO); returned = 0; stay = 1;
        double first = now_ms();
        t = start(limited_waiter, ms);
        while (queued(t) < 1 && !returned) SwitchToThread();
        stop(t);
        in_time = !returned;
        if (returned) CHECK(returned_at - first > ms - 0.1, "a wait of %d ms ended after %.1f", ms, returned_at - first);
        Sleep(ms + 10);
        if (with) give(AUTO);
        stay = 0; ResumeThread(t);
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &r), "a suspended wait with a time limit does not end");
        CHECK(poll(AUTO) == (with && r == WAIT_TIMEOUT ? WAIT_OBJECT_0 : WAIT_TIMEOUT) && (with || r == WAIT_TIMEOUT), "signal %d, the wait ended with %lu: lost or given twice", with, r);
        CloseHandle(t); CloseHandle(obj);
        if (in_time) break;
    }
    test_lowest();
    /* the signal comes from SignalObjectAndWait */
    obj = make(AUTO); t = start_way(SINGLE); b = start_way(SINGLE);
    stop(t);
    CHECK(SignalObjectAndWait(obj, b, 2000, FALSE) == WAIT_OBJECT_0, "SignalObjectAndWait: the other thread waits for the suspended one");
    ResumeThread(t); give(AUTO); CHECK(takes(t), "SignalObjectAndWait: the resumed one");
    CloseHandle(t); CloseHandle(b); CloseHandle(obj);
    /* suspended anywhere on the way into the wait or out of it: every signal ends one wait */
    obj = make(AUTO); round_no = round_done = 0;
    t = start(signal_rounds, 2000);
    for (LONG i = 1; i <= 2000; i++) {
        round_no = i;
        for (LONG n = i % 97; n; n--) YieldProcessor();
        stop(t); SetEvent(obj); ResumeThread(t);
        for (DWORD t0 = GetTickCount(); round_done != i; Sleep(0))
            if (GetTickCount() - t0 > LONG_MS) { printf("FAIL: round %ld: the resumed thread does not get the signal\n", i); exit(1); }
    }
    CHECK(takes(t) && poll(AUTO) == WAIT_TIMEOUT, "a signal too many");
    CloseHandle(t); CloseHandle(obj);
}

/* ---- processes: named objects, a suspended waiter here, a second process that waits, then one that gives the signal ---- */
static HANDLE named(int k, const char *what)
{
    char name[64];
    snprintf(name, sizeof name, "titania-suspended-%d-%s", k, what);
    return !strcmp(what, "obj") && k == SEMA ? CreateSemaphoreA(NULL, 0, 9, name) : !strcmp(what, "obj") && k == TIMER ? CreateWaitableTimerA(NULL, FALSE, name) : CreateEventA(NULL, FALSE, FALSE, name);
}
static int second_process(void)
{
    for (int k = 0; k < PULSE; k++) if (k != MANUAL) {
        HANDLE got_it = named(k, "got"), go = named(k, "go");
        obj = named(k, "obj");
        if (WaitForSingleObject(obj, LONG_MS) != WAIT_OBJECT_0) return 1;
        SetEvent(got_it);
        if (WaitForSingleObject(go, LONG_MS) != WAIT_OBJECT_0) return 1;
        give(k);
    }
    return 0;
}
static void test_processes(void)
{
    char cmd[MAX_PATH + 16];
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    HANDLE got_it[PULSE], go[PULSE], o[PULSE], t, b;
    signals_begin();
    for (int k = 0; k < PULSE; k++) { got_it[k] = named(k, "got"); go[k] = named(k, "go"); o[k] = named(k, "obj"); }
    snprintf(cmd, sizeof cmd, "\"%s\" second", _pgmptr);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("FAIL: CreateProcess: error %lu\n", GetLastError()); exit(1); }
    for (int k = 0; k < PULSE; k++) if (k != MANUAL) {
        obj = o[k];
        t = start_way(SINGLE); stop(t);
        give(k);
        if (WaitForSingleObject(got_it[k], 5000) != WAIT_OBJECT_0) { printf("FAIL: %s: the other process waits for a suspended thread of this one\n", signal_name[k]); InterlockedIncrement(&fails); break; }
        b = start_way(SINGLE);
        SetEvent(go[k]);
        CHECK(takes(b), "%s: a signal of the other process goes to the suspended thread", signal_name[k]);
        ResumeThread(t);
        CHECK(WaitForSingleObject(t, 10) == WAIT_TIMEOUT, "%s: one signal for two", signal_name[k]);
        give(k);
        CHECK(takes(t), "%s: the resumed one", signal_name[k]);
        CloseHandle(t); CloseHandle(b);
    }
    DWORD code = 1;
    if (fails) TerminateProcess(pi.hProcess, 1);
    CHECK(WaitForSingleObject(pi.hProcess, LONG_MS) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0, "the other process ended with %lu", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ---- bench ---- */
static volatile LONG quit, turn, jobs, done;
static DWORD WINAPI bench_partner(void *arg)   /* answers every turn */
{
    int with_cv = (int)(INT_PTR)arg;
    for (LONG mine = 1;; mine += 2) {
        if (with_cv) { AcquireSRWLockExclusive(&srw); while (turn < mine && !quit) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); turn++; ReleaseSRWLockExclusive(&srw); WakeConditionVariable(&cv); }
        else { LONG v; while ((v = turn) < mine && !quit) WaitOnAddress(&turn, &v, 4, INFINITE); InterlockedIncrement(&turn); WakeByAddressSingle((void *)&turn); }
        if (quit) return 0;
    }
}
static HANDLE there, back;
static DWORD WINAPI bench_event_partner(void *arg) { (void)arg; while (!quit) { WaitForSingleObject(there, INFINITE); SetEvent(back); } return 0; }
static DWORD WINAPI bench_mutex_partner(void *arg) { for (int i = 0; i < (int)(INT_PTR)arg; i++) { WaitForSingleObject(there, INFINITE); Sleep(0); ReleaseMutex(there); } return 0; }
static DWORD WINAPI bench_worker(void *arg)   /* a pool of workers: a job is short */
{
    int with_cv = (int)(INT_PTR)arg;
    while (!quit) {
        if (with_cv) {
            AcquireSRWLockExclusive(&srw);
            while (!jobs && !quit) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0);
            if (jobs) jobs--;
            ReleaseSRWLockExclusive(&srw);
        } else for (LONG v; !quit;) { v = jobs; if (!v) WaitOnAddress(&jobs, &v, 4, INFINITE); else if (InterlockedCompareExchange(&jobs, v - 1, v) == v) break; }
        for (int i = 0; i < 40; i++) YieldProcessor();
        InterlockedIncrement(&done);
    }
    return 0;
}
static int bench(const char *what, int n, int threads)
{
    HANDLE t[8], m = CreateMutexW(NULL, FALSE, NULL);
    int with_cv = strstr(what, "cv") != NULL;
    if (!strcmp(what, "srw")) for (int i = 0; i < n; i++) { AcquireSRWLockExclusive(&srw); ReleaseSRWLockExclusive(&srw); AcquireSRWLockShared(&srw); ReleaseSRWLockShared(&srw); if (TryAcquireSRWLockShared(&srw)) ReleaseSRWLockShared(&srw); }
    else if (!strcmp(what, "address")) for (int i = 0; i < n; i++) WakeByAddressSingle((void *)&word);
    else if (!strcmp(what, "cv")) for (int i = 0; i < n; i++) WakeConditionVariable(&cv);
    else if (!strcmp(what, "mutex")) for (int i = 0; i < n; i++) { WaitForSingleObject(m, INFINITE); ReleaseMutex(m); }
    else if (!strcmp(what, "event")) { there = CreateEventW(NULL, FALSE, FALSE, NULL); for (int i = 0; i < n; i++) { SetEvent(there); WaitForSingleObject(there, INFINITE); } }
    else if (!strcmp(what, "semaphore")) { there = CreateSemaphoreW(NULL, 0, 9, NULL); for (int i = 0; i < n; i++) { ReleaseSemaphore(there, 1, NULL); WaitForSingleObject(there, INFINITE); } }
    else if (!strncmp(what, "multiple", 8)) {   /* multiple2, multiple64: the last one is signalled */
        HANDLE all[64]; int c = atoi(what + 8);
        for (int i = 0; i < c; i++) all[i] = CreateEventW(NULL, TRUE, i == c - 1, NULL);
        for (int i = 0; i < n; i++) WaitForMultipleObjects(c, all, FALSE, INFINITE);
    }
    else if (!strcmp(what, "timeout")) { there = CreateEventW(NULL, FALSE, FALSE, NULL); for (int i = 0; i < n; i++) WaitForSingleObject(there, 1); }   /* a wait that sleeps */
    else if (!strcmp(what, "turns-event")) {
        there = CreateEventW(NULL, FALSE, FALSE, NULL); back = CreateEventW(NULL, FALSE, FALSE, NULL);
        t[0] = start(bench_event_partner, 0);
        for (int i = 0; i < n; i++) { SetEvent(there); WaitForSingleObject(back, INFINITE); }
        quit = 1; SetEvent(there); WaitForSingleObject(t[0], LONG_MS);
    } else if (!strcmp(what, "crowd-mutex")) {   /* n turns each */
        there = CreateMutexW(NULL, FALSE, NULL);
        for (int i = 0; i < threads; i++) t[i] = start(bench_mutex_partner, n);
        WaitForMultipleObjects(threads, t, TRUE, INFINITE);
    } else if (!strncmp(what, "turns", 5)) {   /* turns-address, turns-cv: n wake-ups there and back, one waiter each */
        t[0] = start(bench_partner, with_cv);
        for (LONG i = 0; i < n; i++) {
            if (with_cv) { AcquireSRWLockExclusive(&srw); turn++; ReleaseSRWLockExclusive(&srw); WakeConditionVariable(&cv); AcquireSRWLockExclusive(&srw); while (turn < 2 * i + 2) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); ReleaseSRWLockExclusive(&srw); }
            else { LONG v; InterlockedIncrement(&turn); WakeByAddressSingle((void *)&turn); while ((v = turn) < 2 * i + 2) WaitOnAddress(&turn, &v, 4, INFINITE); }
        }
        quit = 1; WakeAllConditionVariable(&cv); WakeByAddressAll((void *)&turn);
        WaitForSingleObject(t[0], LONG_MS);
    } else if (!strncmp(what, "pool", 4)) {   /* pool-address, pool-cv: n ms, one thread gives out jobs, 8 at most wait to be done */
        LARGE_INTEGER a, b, f; FILETIME c, e, k0, u0, k1, u1;
        for (int i = 0; i < threads; i++) t[i] = start(bench_worker, with_cv);
        Sleep(50);
        QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a); GetProcessTimes(GetCurrentProcess(), &c, &e, &k0, &u0);
        LONG first = done;
        do {
            if (with_cv) { AcquireSRWLockExclusive(&srw); if (jobs < 8) jobs++; ReleaseSRWLockExclusive(&srw); WakeConditionVariable(&cv); }
            else { if (jobs < 8) InterlockedIncrement(&jobs); WakeByAddressSingle((void *)&jobs); }
            for (int i = 0; i < 40; i++) YieldProcessor();
            QueryPerformanceCounter(&b);
        } while ((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart < n);
        LONG last = done;
        GetProcessTimes(GetCurrentProcess(), &c, &e, &k1, &u1);
        printf("%s %d: %ld jobs in %d ms, processor time %lu ms user, %lu ms kernel\n", what, threads, last - first, n, (u1.dwLowDateTime - u0.dwLowDateTime) / 10000, (k1.dwLowDateTime - k0.dwLowDateTime) / 10000);
        quit = 1;
        for (int i = 0; i < 50; i++) { jobs = 8; WakeAllConditionVariable(&cv); WakeByAddressAll((void *)&jobs); Sleep(1); }
        WaitForMultipleObjects(threads, t, TRUE, LONG_MS);
    } else return 1;
    return 0;
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);   /* (what was found is seen even if it hangs later) */
    InitializeCriticalSection(&cs);
    if (!strcmp(part, "second")) return second_process();
    if (!strcmp(part, "bench") && argc > 3) return bench(argv[2], atoi(argv[3]), argc > 4 ? atoi(argv[4]) : 1);
    queued = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestWaitQueued");
    region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    hold_object = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestHoldObject");
    if (!queued || !region) { printf("FAIL: a test hook is missing\n"); return 1; }
#define PART(n, call) do { if (!*part || !strcmp(part, n)) call; } while (0)
    PART("order", test_order());
    PART("turns", test_turns());
    PART("locks", test_suspended(FALSE));
    PART("locks", test_ended_in_call());
    PART("ended", test_ended());   /* (a process of its own: a writer that was ended counts for good, for its lock) */
    PART("writer", test_running_writer());
    PART("mutex", test_suspended(TRUE));
    PART("resumed", test_resumed());
    PART("resumed", test_resumed_early());
    PART("signals", test_signals());
    PART("moments", test_moments());
    PART("processes", test_processes());
    if (!fails) printf("TEST_WAKE_ORDER_1440 OK\n");
    return fails != 0;
}
