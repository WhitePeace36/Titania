/*
 * An event, mutex or timer changes while another thread hands it to another process for the first time (its state moves into a shared page).
 *
 *  - events (SHE-1): SetEvent, ResetEvent, PulseEvent, NtSetEvent, NtResetEvent, NtPulseEvent and the runtime's own signals (overlapped I/O)
 *    come to the object's lock behind DuplicateHandle. Bug: the change went into the old state, which nobody reads any more: a hang.
 *  - waits (SHE-4): a wait that began before takes the object under the lock that the other process uses, too. Bug: it took it without.
 *  - mutex (SHE-5): a thread already waits for the mutex and an event; the mutex is inherited, the child takes it and is ended.
 *    Bug: the wait never came back.
 *  - cancel (SHE-2): two threads cancel one pool timer with SetThreadpoolTimerEx(NULL): one of them gets TRUE. Bug: both.
 *
 * The order is certain: TitaniaTestHoldObject holds the lock until all have gone to sleep for it, and the first one is woken first.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define LONG_MS 3000
typedef LONG NTSTATUS_;
typedef NTSTATUS_ (NTAPI *nt_event_fn)(HANDLE, LONG *);
typedef NTSTATUS_ (NTAPI *nt_wait_fn)(HANDLE, BOOLEAN, LARGE_INTEGER *);
static int (WINAPI *queued)(HANDLE);              /* threads that sleep for an object's lock; entries of a thread's wait */
static BOOL (WINAPI *hold)(HANDLE, LONG *, LONG *);
static BOOL (WINAPI *share)(HANDLE, LONG *, LONG *);
static nt_event_fn nt_set, nt_reset, nt_pulse;
static nt_wait_fn nt_wait;

static void die(const char *what) { printf("FAIL: %s, error %lu\n", what, GetLastError()); exit(1); }
static HANDLE start(LPTHREAD_START_ROUTINE f) { HANDLE t = CreateThread(NULL, 0, f, NULL, 0, NULL); if (!t) die("CreateThread"); return t; }
static void until_queued(HANDLE h, int n)
{
    for (DWORD t0 = GetTickCount(); queued(h) < n; Sleep(1)) if (GetTickCount() - t0 > LONG_MS) die("nobody comes to the lock or into the wait");
}
/* t is the nth that comes to the lock of h, and sleeps for it (counted, then Linux says so): the next one is behind it */
static void until_asleep(HANDLE h, int n, HANDLE t)
{
    char path[64], line[128];
    BOOL asleep = FALSE;
    until_queued(h, n);
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\status", linux_id(GetThreadId(t)));
    for (DWORD t0 = GetTickCount(); !asleep; Sleep(1)) {
        FILE *f = fopen(path, "rb");
        while (f && !asleep && fgets(line, sizeof line, f)) asleep = !strncmp(line, "State:\tS", 8);
        if (f) fclose(f);
        if (GetTickCount() - t0 > LONG_MS) die("a thread does not sleep for the lock");
    }
}
static void until(volatile LONG *v) { for (DWORD t0 = GetTickCount(); !*v; Sleep(0)) if (GetTickCount() - t0 > LONG_MS) die("a thread does not come"); }
static HANDLE child_of(const char *exe, const char *args, DWORD flags, PROCESS_INFORMATION *pi)
{
    char cmd[2 * MAX_PATH];
    STARTUPINFOA si = { sizeof si };
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, flags, NULL, NULL, &si, pi)) die("CreateProcess");
    return pi->hProcess;
}

/* ---- one operation that comes to the lock behind the one that shares the object ---- */
static HANDLE obj, other, other_process, pipe_end;
static OVERLAPPED ov;
static char data[1];
static LONG prev, ready, go, held, page_go;
static volatile LONG done, begin_share, begin_op;
static DWORD result;
enum { SET, RESET, PULSE, NT_SET, NT_RESET, NT_PULSE, IO_DONE, IO_BEGIN, OPS };
static const char *const op_name[] = { "SetEvent", "ResetEvent", "PulseEvent", "NtSetEvent", "NtResetEvent", "NtPulseEvent", "ReadFile that ends", "ReadFile that begins" };
static int op;

static DWORD WINAPI holder(void *arg) { (void)arg; return hold(obj, &ready, &go); }
static DWORD WINAPI duplicates(void *arg)
{
    HANDLE there = NULL;
    (void)arg;
    until(&begin_share);
    return DuplicateHandle(GetCurrentProcess(), obj, other_process, &there, 0, FALSE, DUPLICATE_SAME_ACCESS);
}
static DWORD WINAPI operates(void *arg)
{
    DWORD n;
    (void)arg;
    until(&begin_op);
    switch (op) {
    case SET: return SetEvent(obj);
    case RESET: return ResetEvent(obj);
    case PULSE: return PulseEvent(obj);
    case NT_SET: return !nt_set(obj, &prev);
    case NT_RESET: return !nt_reset(obj, &prev);
    case NT_PULSE: return !nt_pulse(obj, &prev);
    case IO_DONE: return WriteFile(other, "x", 1, &n, NULL);
    default:   /* (looked at here: the end of this thread cancels the read, which sets the event) */
        ov.hEvent = obj;
        return !ReadFile(pipe_end, data, 1, NULL, &ov) && GetLastError() == ERROR_IO_PENDING && WaitForSingleObject(obj, 0) == WAIT_TIMEOUT;
    }
}
static DWORD WINAPI waits(void *arg) { (void)arg; return WaitForSingleObject(obj, INFINITE); }

static void test_events(const char *exe)
{
    PROCESS_INFORMATION pi;
    other_process = child_of(exe, "child", CREATE_SUSPENDED, &pi);
    for (op = SET; op < OPS; op++)
        for (int waiter = 0; waiter < (op == SET || op == NT_SET || op == PULSE || op == NT_PULSE ? 2 : 1); waiter++) {
            BOOL was = !waiter && op != SET && op != NT_SET && op != IO_DONE, sets = op == SET || op == NT_SET || op == IO_DONE;
            HANDLE t[3], w = NULL;
            DWORD ok;
            obj = CreateEventW(NULL, TRUE, was, NULL);
            if (op == IO_DONE || op == IO_BEGIN) {
                char name[64];
                snprintf(name, sizeof name, "\\\\.\\pipe\\event_share_%lu_%d", GetCurrentProcessId(), op);
                pipe_end = CreateNamedPipeA(name, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 64, 64, 0, NULL);
                other = CreateFileA(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
                if (pipe_end == INVALID_HANDLE_VALUE || other == INVALID_HANDLE_VALUE) die("no pipe");
                memset(&ov, 0, sizeof ov);
                ov.hEvent = obj;
                if (op == IO_DONE && (ReadFile(pipe_end, data, 1, NULL, &ov) || GetLastError() != ERROR_IO_PENDING)) die("ReadFile");
            }
            if (waiter) { w = start(waits); until_queued(w, 1); }
            ready = go = 0; begin_share = begin_op = 0; prev = 7;
            t[0] = start(holder); t[1] = start(duplicates); t[2] = start(operates);
            until(&ready);
            begin_share = 1; until_asleep(obj, 1, t[1]);
            begin_op = 1; until_asleep(obj, 2, t[2]);
            go = 1;
            if (WaitForMultipleObjects(3, t, TRUE, LONG_MS) >= 3) die("the threads do not end");
            for (int i = 1; i < 3; i++) CHECK(GetExitCodeThread(t[i], &ok) && ok, "%s: %s failed", op_name[op], i == 1 ? "DuplicateHandle" : op == IO_BEGIN ? "the event is still set, or it" : "it");
            if (op == NT_SET || op == NT_RESET || op == NT_PULSE) CHECK(prev == was, "%s: the state before is %ld", op_name[op], prev);
            DWORD got = WaitForSingleObject(obj, op == IO_DONE ? 1000 : 0);
            if (op != IO_BEGIN) CHECK(got == (sets ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "%s while the event is shared: a wait answers %lu", op_name[op], got);
            if (waiter) {
                CHECK(WaitForSingleObject(w, 1000) == WAIT_OBJECT_0, "%s while the event is shared: its waiter sleeps on", op_name[op]);
                SetEvent(obj);
                if (WaitForSingleObject(w, LONG_MS)) die("the waiter does not end");
                CloseHandle(w);
            }
            if (op == IO_DONE || op == IO_BEGIN) { CloseHandle(other); CloseHandle(pipe_end); }
            for (int i = 0; i < 3; i++) CloseHandle(t[i]);
            CloseHandle(obj);
        }
    TerminateProcess(pi.hProcess, 0);
}

/* ---- waits ---- */
enum { WAIT_ONE, WAIT_ONE_0, NT_WAIT, SIGNAL_AND_WAIT, SIGNAL_SHARED, WAIT_ALL, WAITS };
static const char *const wait_name[] = { "WaitForSingleObject", "WaitForSingleObject, 0 ms", "NtWaitForSingleObject", "SignalObjectAndWait, the awaited one shared",
    "SignalObjectAndWait, the signalled one shared", "WaitForMultipleObjects, all" };
static DWORD WINAPI shares(void *arg) { (void)arg; until(&begin_share); return share(obj, &held, &page_go); }
static DWORD WINAPI waits_too(void *arg)
{
    HANDLE two[2] = { obj, other };
    (void)arg;
    until(&begin_op);
    switch (op) {
    case WAIT_ONE: result = WaitForSingleObject(obj, INFINITE); break;
    case WAIT_ONE_0: result = WaitForSingleObject(obj, 0); break;
    case NT_WAIT: result = (DWORD)nt_wait(obj, FALSE, NULL); break;
    case SIGNAL_AND_WAIT: result = SignalObjectAndWait(other, obj, INFINITE, FALSE); break;
    case SIGNAL_SHARED: result = SignalObjectAndWait(obj, other, INFINITE, FALSE); break;
    default: result = WaitForMultipleObjects(2, two, TRUE, INFINITE); break;
    }
    done = 1;
    return 0;
}
static void test_waits(void)
{
    if (!share) die("no TitaniaTestShareObject");
    for (op = 0; op < WAITS; op++) {
        HANDLE t[3];
        obj = CreateEventW(NULL, FALSE, op != SIGNAL_SHARED, NULL);
        other = CreateEventW(NULL, op == WAIT_ALL, op == SIGNAL_SHARED, NULL);
        ready = go = held = page_go = 0; begin_share = begin_op = done = 0;
        t[0] = start(holder); t[1] = start(shares); t[2] = start(waits_too);
        until(&ready);
        if (op == WAIT_ALL) {   /* it waits already when the event is shared, and looks again when the other one is signalled */
            go = 1;
            begin_op = 1; until_queued(t[2], 2);
            begin_share = 1; until(&held);
            SetEvent(other);
        } else {
            begin_share = 1; until_asleep(obj, 1, t[1]);
            begin_op = 1; until_asleep(obj, 2, t[2]);
            go = 1; until(&held);
        }
        Sleep(50);
        CHECK(!done, "%s takes the event while another process has its lock", wait_name[op]);
        page_go = 1;
        if (WaitForMultipleObjects(3, t, TRUE, LONG_MS) >= 3) die("the threads do not end");
        CHECK(result == WAIT_OBJECT_0, "%s: %lu", wait_name[op], result);
        CHECK(WaitForSingleObject(obj, 0) == (op == SIGNAL_SHARED ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "%s: the event afterwards", wait_name[op]);
        for (int i = 0; i < 3; i++) CloseHandle(t[i]);
        CloseHandle(obj); CloseHandle(other);
    }
}

/* ---- mutex ---- */
static DWORD WINAPI waits_both(void *arg) { HANDLE two[2] = { obj, other }; (void)arg; return WaitForMultipleObjects(2, two, TRUE, INFINITE); }
static void test_mutex(const char *exe)
{
    SECURITY_ATTRIBUTES inherit = { sizeof inherit, NULL, TRUE };
    PROCESS_INFORMATION pi;
    char args[64];
    HANDLE taken = CreateEventW(&inherit, TRUE, FALSE, NULL), t;
    DWORD r = 0;
    obj = CreateMutexW(&inherit, FALSE, NULL);
    other = CreateEventW(NULL, TRUE, FALSE, NULL);
    t = start(waits_both); until_queued(t, 2);
    snprintf(args, sizeof args, "own %llu %llu", (unsigned long long)(ULONG_PTR)obj, (unsigned long long)(ULONG_PTR)taken);
    child_of(exe, args, 0, &pi);
    if (WaitForSingleObject(taken, 10000)) die("the child does not take the mutex");
    SetEvent(other);
    CHECK(WaitForSingleObject(t, 50) == WAIT_TIMEOUT, "the wait came back while the child has the mutex");
    TerminateProcess(pi.hProcess, 0);
    if (WaitForSingleObject(pi.hProcess, LONG_MS)) die("the child does not end");
    CHECK(WaitForSingleObject(t, 1500) == WAIT_OBJECT_0, "the owner in another process was ended: the wait sleeps on");
    GetExitCodeThread(t, &r);
    CHECK(r == WAIT_ABANDONED_0, "the wait answers %lu", r);
}

/* ---- cancel ---- */
static VOID CALLBACK never(PTP_CALLBACK_INSTANCE i, PVOID c, PTP_TIMER t) { (void)i; (void)c; (void)t; }
static BOOL (WINAPI *set_ex)(PTP_TIMER, FILETIME *, DWORD, DWORD);
static PTP_TIMER timer;
static volatile LONG round_no, answered, cancelled;
#define ROUNDS 2000
static DWORD WINAPI cancels(void *arg)
{
    (void)arg;
    for (LONG i = 1; i <= ROUNDS; i++) {
        while (round_no != i) YieldProcessor();
        if (set_ex(timer, NULL, 0, 0)) InterlockedIncrement(&cancelled);
        InterlockedIncrement(&answered);
    }
    return 0;
}
static void test_cancel(void)
{
    ULARGE_INTEGER due = { .QuadPart = (ULONGLONG)-600000000LL };
    FILETIME ft = { due.LowPart, due.HighPart };
    HANDLE t[2];
    int both = 0, none = 0;
    set_ex = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetThreadpoolTimerEx");
    timer = CreateThreadpoolTimer(never, NULL, NULL);
    if (!set_ex || !timer) die("no pool timer");
    for (int i = 0; i < 2; i++) t[i] = start(cancels);
    for (LONG i = 1; i <= ROUNDS; i++) {
        answered = cancelled = 0;
        SetThreadpoolTimer(timer, &ft, 0, 0);
        round_no = i;
        while (answered != 2) YieldProcessor();
        both += cancelled == 2; none += cancelled == 0;
    }
    WaitForMultipleObjects(2, t, TRUE, LONG_MS);
    CHECK(!both && !none, "of %d timers %d were cancelled twice and %d by nobody", ROUNDS, both, none);
    SetThreadpoolTimer(timer, &ft, 0, 0);
    CHECK(set_ex(timer, &ft, 0, 0), "set again: it was set");
    CHECK(set_ex(timer, NULL, 0, 0), "cancelled: it was set");
    CHECK(!set_ex(timer, &ft, 0, 0), "set after a cancel: it was not set");
    SetThreadpoolTimer(timer, NULL, 0, 0);
    CloseThreadpoolTimer(timer);
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    HMODULE k = GetModuleHandleA("kernel32.dll"), n = GetModuleHandleA("ntdll.dll");
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(what, "own") && argc > 3) {
        WaitForSingleObject((HANDLE)(ULONG_PTR)strtoull(argv[2], NULL, 10), INFINITE);
        SetEvent((HANDLE)(ULONG_PTR)strtoull(argv[3], NULL, 10));
        Sleep(INFINITE);
    }
    queued = (void *)GetProcAddress(k, "TitaniaTestWaitQueued");
    hold = (void *)GetProcAddress(k, "TitaniaTestHoldObject");
    share = (void *)GetProcAddress(k, "TitaniaTestShareObject");
    nt_set = (void *)GetProcAddress(n, "NtSetEvent"); nt_reset = (void *)GetProcAddress(n, "NtResetEvent"); nt_pulse = (void *)GetProcAddress(n, "NtPulseEvent");
    nt_wait = (void *)GetProcAddress(n, "NtWaitForSingleObject");
    if (!queued || !hold || queued(GetCurrentThread()) < 0) die("TITANIA_TEST_HOOKS=1 is not set");
    if (!strcmp(what, "events")) test_events(argv[0]);
    else if (!strcmp(what, "waits")) test_waits();
    else if (!strcmp(what, "mutex")) test_mutex(argv[0]);
    else if (!strcmp(what, "cancel")) test_cancel();
    else die("events, waits, mutex or cancel");
    if (!fails) printf("TEST_EVENT_SHARE_1440 %s OK\n", what);
    return fails != 0;
}
