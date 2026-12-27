/* Kernel-object synchronization: events, mutexes, semaphores, waits (single, any, all),
 * SignalObjectAndWait, alertable waits and APCs, plus stress tests for the per-object lock
 * protocol (wait-all atomicity under concurrent signals, handoff exactness, mutex abandonment
 * under contention). Expected values follow Windows (Wine's kernel32/tests/sync.c). */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"
#include "parts.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (GetLastError %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static HANDLE thread(LPTHREAD_START_ROUTINE fn, void *arg) { return CreateThread(NULL, 0, fn, arg, 0, NULL); }
static void join(HANDLE t) { CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0); CloseHandle(t); }

/* ------------------------------------------------------------------ events */

struct waiter_arg { HANDLE h; DWORD timeout; volatile LONG *woken; DWORD result; };
static DWORD WINAPI wait_thread(void *p)
{
    struct waiter_arg *a = p;
    a->result = WaitForSingleObject(a->h, a->timeout);
    if (a->result == WAIT_OBJECT_0 || a->result == WAIT_ABANDONED_0) InterlockedIncrement(a->woken);
    return 0;
}
/* Returns once thread t has n entries on wait lists (it is queued on its n objects), or has ended. Titania's
 * test hook (TITANIA_TEST_HOOKS=1) tells; elsewhere (Windows) a pause has to do. */
static void wait_queued(HANDLE t, int n)
{
    static int (WINAPI *queued)(HANDLE); static int looked;
    if (!looked) { queued = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestWaitQueued"); looked = 1; if (queued && queued(GetCurrentThread()) < 0) queued = NULL; CHECK(queued || !test_hooks_on()); }
    if (!queued) { Sleep(150); return; }
    for (int i = 0; i < 20000; i++) {
        if (queued(t) >= n || WaitForSingleObject(t, 0) == WAIT_OBJECT_0) return;
        Sleep(i < 200 ? 0 : 1);
    }
    printf("FAIL: thread never queued its wait\n"); fails++;
}
/* n threads block on h; returns after they are queued (or done) */
static void start_waiters(HANDLE h, int n, DWORD timeout, volatile LONG *woken, struct waiter_arg *args, HANDLE *ts)
{
    for (int i = 0; i < n; i++) { args[i].h = h; args[i].timeout = timeout; args[i].woken = woken; args[i].result = 0xdead; ts[i] = thread(wait_thread, &args[i]); }
    for (int i = 0; i < n; i++) wait_queued(ts[i], 1);
}

static void test_events(void)
{
    SetLastError(0xdeadbeef);
    HANDLE e = CreateEventA(NULL, FALSE, TRUE, NULL);
    CHECK(e != NULL && GetLastError() == 0);
    CHECK(WaitForSingleObject(e, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(e, 0) == WAIT_TIMEOUT);           /* auto-reset: consumed */
    CHECK(SetEvent(e) && SetEvent(e));                            /* setting twice is one signal */
    CHECK(WaitForSingleObject(e, 0) == WAIT_OBJECT_0 && WaitForSingleObject(e, 0) == WAIT_TIMEOUT);
    CHECK(SetEvent(e) && ResetEvent(e) && WaitForSingleObject(e, 0) == WAIT_TIMEOUT);
    HANDLE m = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(SetEvent(m));
    CHECK(WaitForSingleObject(m, 0) == WAIT_OBJECT_0 && WaitForSingleObject(m, 0) == WAIT_OBJECT_0);   /* manual stays */
    CHECK(ResetEvent(m) && WaitForSingleObject(m, 0) == WAIT_TIMEOUT);
    HANDLE ex = CreateEventExW(NULL, NULL, CREATE_EVENT_MANUAL_RESET | CREATE_EVENT_INITIAL_SET, EVENT_ALL_ACCESS);
    CHECK(ex && WaitForSingleObject(ex, 0) == WAIT_OBJECT_0 && WaitForSingleObject(ex, 0) == WAIT_OBJECT_0);
    CloseHandle(ex);

    /* failures: invalid handle, wrong object type */
    HANDLE mtx = CreateMutexA(NULL, FALSE, NULL);
    SetLastError(0xdeadbeef); CHECK(!SetEvent((HANDLE)0xdeadbee0) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!ResetEvent(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!PulseEvent((HANDLE)0xdeadbee0) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!SetEvent(mtx) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!ResetEvent(mtx) && GetLastError() == ERROR_INVALID_HANDLE);
    /* a name used by another type */
    HANDLE named = CreateMutexA(NULL, FALSE, "titania-sync-test-typed");
    SetLastError(0xdeadbeef); CHECK(!CreateEventA(NULL, FALSE, FALSE, "titania-sync-test-typed") && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(named);

    /* SetEvent on an auto-reset event with three sleeping waiters wakes exactly one of them */
    volatile LONG woken = 0; struct waiter_arg a[3]; HANDLE ts[3];
    start_waiters(e, 3, 3000, &woken, a, ts);
    CHECK(SetEvent(e)); Sleep(200);
    CHECK(woken == 1);
    CHECK(WaitForSingleObject(e, 0) == WAIT_TIMEOUT);   /* handed to the waiter, not left signaled */
    CHECK(SetEvent(e)); Sleep(200);
    CHECK(SetEvent(e)); Sleep(200);
    CHECK(woken == 3 && WaitForSingleObject(e, 0) == WAIT_TIMEOUT);
    for (int i = 0; i < 3; i++) join(ts[i]);

    /* manual-reset: all waiters wake and the event stays set */
    woken = 0; ResetEvent(m);
    start_waiters(m, 3, 3000, &woken, a, ts);
    CHECK(SetEvent(m)); for (int i = 0; i < 3; i++) join(ts[i]);
    CHECK(woken == 3 && WaitForSingleObject(m, 0) == WAIT_OBJECT_0);

    /* PulseEvent, auto-reset: one current waiter is released, the event ends up reset */
    woken = 0;
    start_waiters(e, 2, 1000, &woken, a, ts);
    CHECK(PulseEvent(e)); Sleep(200);
    CHECK(woken == 1);
    for (int i = 0; i < 2; i++) join(ts[i]);
    CHECK(woken == 1 && WaitForSingleObject(e, 0) == WAIT_TIMEOUT);
    /* PulseEvent, manual-reset: every current waiter is released, then it resets */
    woken = 0; ResetEvent(m);
    start_waiters(m, 3, 3000, &woken, a, ts);
    CHECK(PulseEvent(m));
    for (int i = 0; i < 3; i++) join(ts[i]);
    CHECK(woken == 3);
    CHECK(WaitForSingleObject(m, 0) == WAIT_TIMEOUT);
    /* PulseEvent without waiters leaves it reset */
    CHECK(PulseEvent(m) && WaitForSingleObject(m, 0) == WAIT_TIMEOUT);
    CloseHandle(e); CloseHandle(m); CloseHandle(mtx);
}

/* ------------------------------------------------------------------ mutexes */

static HANDLE g_mtx;
static DWORD WINAPI take_and_exit(void *p) { (void)p; return WaitForSingleObject(g_mtx, 0); }   /* exits owning it */
static DWORD WINAPI try_mutex(void *p) { (void)p; return WaitForSingleObject(g_mtx, 0); }
static DWORD WINAPI release_foreign(void *p) { (void)p; SetLastError(0xdeadbeef); BOOL r = ReleaseMutex(g_mtx); return r ? 1 : GetLastError(); }
static DWORD WINAPI hold_mutex(void *p) { WaitForSingleObject(g_mtx, INFINITE); Sleep((DWORD)(ULONG_PTR)p); return 0; }   /* exits owning it */

static void test_mutexes(void)
{
    SetLastError(0xdeadbeef);
    g_mtx = CreateMutexA(NULL, TRUE, NULL);
    CHECK(g_mtx && GetLastError() == 0);
    HANDLE t = thread(try_mutex, NULL); DWORD code = 0;
    WaitForSingleObject(t, 5000); GetExitCodeThread(t, &code); CloseHandle(t);
    CHECK(code == WAIT_TIMEOUT);                                    /* owned by us */
    CHECK(WaitForSingleObject(g_mtx, 0) == WAIT_OBJECT_0);          /* recursion: 2 */
    CHECK(WaitForSingleObject(g_mtx, INFINITE) == WAIT_OBJECT_0);   /* 3 */
    t = thread(release_foreign, NULL); WaitForSingleObject(t, 5000); GetExitCodeThread(t, &code); CloseHandle(t);
    CHECK(code == ERROR_NOT_OWNER);
    CHECK(ReleaseMutex(g_mtx) && ReleaseMutex(g_mtx) && ReleaseMutex(g_mtx));
    SetLastError(0xdeadbeef); CHECK(!ReleaseMutex(g_mtx) && GetLastError() == ERROR_NOT_OWNER);
    t = thread(try_mutex, NULL); WaitForSingleObject(t, 5000); GetExitCodeThread(t, &code); CloseHandle(t);
    CHECK(code == WAIT_OBJECT_0);                                   /* free now (that thread abandoned it) */
    CHECK(WaitForSingleObject(g_mtx, 0) == WAIT_ABANDONED_0);
    CHECK(WaitForSingleObject(g_mtx, 0) == WAIT_OBJECT_0);          /* abandoned is reported once */
    CHECK(ReleaseMutex(g_mtx) && ReleaseMutex(g_mtx));
    SetLastError(0xdeadbeef); CHECK(!ReleaseMutex((HANDLE)0xdeadbee0) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    SetLastError(0xdeadbeef); CHECK(!ReleaseMutex(ev) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);

    /* abandonment: the owner exits; the next wait reports WAIT_ABANDONED and owns the mutex */
    t = thread(take_and_exit, NULL); join(t);
    CHECK(WaitForSingleObject(g_mtx, 0) == WAIT_ABANDONED_0);
    CHECK(ReleaseMutex(g_mtx));
    /* bug (global-lock version): a thread blocked on a mutex was not woken when the owner
     * thread exited; abandonment was only noticed by the next poll */
    t = thread(hold_mutex, (void *)300); Sleep(100);
    DWORD t0 = GetTickCount();
    CHECK(WaitForSingleObject(g_mtx, 5000) == WAIT_ABANDONED_0);
    CHECK(GetTickCount() - t0 < 2000);
    CHECK(ReleaseMutex(g_mtx));
    join(t);
    /* abandoned in a wait-any at index 1 */
    HANDLE pair[2] = { CreateEventA(NULL, TRUE, FALSE, NULL), g_mtx };
    t = thread(take_and_exit, NULL); join(t);
    CHECK(WaitForMultipleObjects(2, pair, FALSE, 0) == WAIT_ABANDONED_0 + 1);
    CHECK(ReleaseMutex(g_mtx));
    /* and in a wait-all */
    SetEvent(pair[0]);
    t = thread(take_and_exit, NULL); join(t);
    CHECK(WaitForMultipleObjects(2, pair, TRUE, 0) == WAIT_ABANDONED_0);
    CHECK(ReleaseMutex(g_mtx));
    CloseHandle(pair[0]);

    /* a mutex handed to a waiter is owned by it: ReleaseMutex from the old owner fails */
    CHECK(WaitForSingleObject(g_mtx, 0) == WAIT_OBJECT_0);
    volatile LONG woken = 0; struct waiter_arg a; HANDLE ts;
    start_waiters(g_mtx, 1, 5000, &woken, &a, &ts);
    CHECK(ReleaseMutex(g_mtx));
    join(ts);
    CHECK(woken == 1 && a.result == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(g_mtx, 0) == WAIT_ABANDONED_0);   /* that waiter exited owning it */
    CHECK(ReleaseMutex(g_mtx));

    /* named: initial ownership is ignored when the name exists */
    HANDLE n1 = CreateMutexA(NULL, TRUE, "titania-sync-test-mutex");
    SetLastError(0xdeadbeef);
    HANDLE n2 = CreateMutexA(NULL, TRUE, "titania-sync-test-mutex");
    CHECK(n2 && GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(ReleaseMutex(n1));
    SetLastError(0xdeadbeef); CHECK(!ReleaseMutex(n2) && GetLastError() == ERROR_NOT_OWNER);   /* still recursion 1, now released */
    CloseHandle(n2); CloseHandle(n1);
    CloseHandle(g_mtx);
}

/* ------------------------------------------------------------------ semaphores */

static void test_semaphores(void)
{
    SetLastError(0xdeadbeef); CHECK(!CreateSemaphoreA(NULL, 2, 1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!CreateSemaphoreA(NULL, -1, 1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!CreateSemaphoreW(NULL, 0, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE s = CreateSemaphoreA(NULL, 1, 3, NULL);
    CHECK(s != NULL);
    LONG prev = 123;
    /* bug: n <= 0 failed with ERROR_TOO_MANY_POSTS and wrote *prev */
    SetLastError(0xdeadbeef); CHECK(!ReleaseSemaphore(s, 0, &prev) && GetLastError() == ERROR_INVALID_PARAMETER && prev == 123);
    SetLastError(0xdeadbeef); CHECK(!ReleaseSemaphore(s, -1, &prev) && GetLastError() == ERROR_INVALID_PARAMETER && prev == 123);
    /* bug: over the maximum wrote *prev */
    SetLastError(0xdeadbeef); CHECK(!ReleaseSemaphore(s, 3, &prev) && GetLastError() == ERROR_TOO_MANY_POSTS && prev == 123);
    SetLastError(0xdeadbeef); CHECK(ReleaseSemaphore(s, 2, &prev) && prev == 1 && GetLastError() == 0xdeadbeef);
    CHECK(ReleaseSemaphore(s, 0x7FFFFFFF, NULL) == FALSE && GetLastError() == ERROR_TOO_MANY_POSTS);   /* no overflow */
    CHECK(WaitForSingleObject(s, 0) == WAIT_OBJECT_0 && WaitForSingleObject(s, 0) == WAIT_OBJECT_0 && WaitForSingleObject(s, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(s, 0) == WAIT_TIMEOUT);
    SetLastError(0xdeadbeef); CHECK(!ReleaseSemaphore((HANDLE)0xdeadbee0, 1, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    SetLastError(0xdeadbeef); CHECK(!ReleaseSemaphore(ev, 1, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(ev);

    /* releasing 2 units with three sleeping waiters wakes exactly two */
    volatile LONG woken = 0; struct waiter_arg a[3]; HANDLE ts[3];
    start_waiters(s, 3, 1500, &woken, a, ts);
    CHECK(ReleaseSemaphore(s, 2, &prev) && prev == 0);
    Sleep(200);
    CHECK(woken == 2);
    CHECK(WaitForSingleObject(s, 0) == WAIT_TIMEOUT);   /* both units went to waiters */
    for (int i = 0; i < 3; i++) join(ts[i]);
    CHECK(woken == 2);
    CloseHandle(s);
}

/* ------------------------------------------------------------------ waits */

static DWORD WINAPI delayed_set(void *p) { Sleep(150); SetEvent(p); return 0; }
static DWORD WINAPI delay_forever(void *p)
{
    NTSTATUS (WINAPI *pNtDelayExecution)(BOOLEAN, const LARGE_INTEGER *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDelayExecution");
    LARGE_INTEGER v; v.QuadPart = -0x7FFFFFFFFFFFFFFFll;
    (void)p;
    return pNtDelayExecution ? (DWORD)pNtDelayExecution(FALSE, &v) : 0;
}
static void test_wait_single(void)
{
    HANDLE sig = CreateEventW(NULL, TRUE, TRUE, NULL), non = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0xdeadbeef); CHECK(WaitForSingleObject((HANDLE)0xdeadbee0, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(NULL, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(non, 0) == WAIT_TIMEOUT && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(sig, 0) == WAIT_OBJECT_0 && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef); CHECK(WaitForSingleObjectEx(sig, 0, TRUE) == WAIT_OBJECT_0 && GetLastError() == 0xdeadbeef);
    /* pseudo handles: the current process and thread are waitable and never signaled */
    CHECK(WaitForSingleObject(GetCurrentProcess(), 0) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(GetCurrentThread(), 0) == WAIT_TIMEOUT);
    DWORD t0 = GetTickCount();
    CHECK(WaitForSingleObject(GetCurrentProcess(), 100) == WAIT_TIMEOUT);
    CHECK(GetTickCount() - t0 >= 90);
    /* std handles are translated by kernel32 */
    DWORD r = WaitForSingleObject((HANDLE)(ULONG_PTR)STD_OUTPUT_HANDLE, 0);
    CHECK(r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT);
    r = WaitForSingleObject((HANDLE)(LONG_PTR)-11, 0);
    CHECK(r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT);
    HANDLE stdh[1] = { (HANDLE)(ULONG_PTR)STD_ERROR_HANDLE };
    r = WaitForMultipleObjects(1, stdh, FALSE, 0);
    CHECK(r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT);
    /* a timeout lasts about as long as asked */
    t0 = GetTickCount();
    CHECK(WaitForSingleObject(non, 120) == WAIT_TIMEOUT);
    DWORD dt = GetTickCount() - t0;
    CHECK(dt >= 100 && dt < 1000);
    /* NtWaitForSingleObject takes pseudo handles, not std handles */
    NTSTATUS (WINAPI *pNtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWaitForSingleObject");
    CHECK(pNtWaitForSingleObject != NULL);
    if (pNtWaitForSingleObject) {
        LARGE_INTEGER zero; zero.QuadPart = 0;
        CHECK(pNtWaitForSingleObject(GetCurrentProcess(), FALSE, &zero) == STATUS_TIMEOUT);
        CHECK(pNtWaitForSingleObject(sig, FALSE, &zero) == STATUS_WAIT_0);
        CHECK(pNtWaitForSingleObject((HANDLE)(ULONG_PTR)STD_OUTPUT_HANDLE, FALSE, &zero) == (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */);
        /* bug: very long NT timeouts were cut down: the millisecond count to 32 bits (2^32 + 5 ms waited 5 ms),
         * INT64_MIN ("forever") negated to itself. They wait until the object is signaled. */
        static const LONGLONG longs[] = { -(LONGLONG)0x100000005ll * 10000, (LONGLONG)0x8000000000000000ull, 0x7FFFFFFFFFFFFFFFll };
        for (unsigned k = 0; k < sizeof longs / sizeof longs[0]; k++) {
            HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
            HANDLE t = thread(delayed_set, ev);
            LARGE_INTEGER tmo; tmo.QuadPart = longs[k];
            DWORD t1 = GetTickCount();
            CHECK(pNtWaitForSingleObject(ev, FALSE, &tmo) == STATUS_WAIT_0 && GetTickCount() - t1 >= 100);
            join(t); CloseHandle(ev);
        }
        /* NtDelayExecution with such an interval sleeps (i386: the seconds wrapped and it returned at once) */
        HANDLE sl = thread(delay_forever, NULL);
        CHECK(WaitForSingleObject(sl, 300) == WAIT_TIMEOUT);
        TerminateThread(sl, 0); CloseHandle(sl);
    }
    /* bug: a handle value with its low two bits set was invalid. They are tag bits Windows ignores in every
     * handle call (Wine kernel32/tests/sync.c test_WaitForSingleObject) */
    for (ULONG_PTR tag = 1; tag <= 3; tag++) {
        HANDLE ts = (HANDLE)((ULONG_PTR)sig | tag), tn = (HANDLE)((ULONG_PTR)non | tag);
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject((HANDLE)(0xdeadbee0 | tag), 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject((HANDLE)tag, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);   /* NULL with tag bits */
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(tn, 0) == WAIT_TIMEOUT && GetLastError() == 0xdeadbeef);
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(ts, 0) == WAIT_OBJECT_0 && GetLastError() == 0xdeadbeef);
        HANDLE both[2] = { tn, ts };
        CHECK(WaitForMultipleObjects(2, both, FALSE, 0) == WAIT_OBJECT_0 + 1);
        CHECK(WaitForMultipleObjects(2, both, TRUE, 0) == WAIT_TIMEOUT);
        HANDLE twice[2] = { sig, ts };   /* the same object twice in a wait-all */
        SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(2, twice, TRUE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER);
        if (pNtWaitForSingleObject) { LARGE_INTEGER zero; zero.QuadPart = 0; CHECK(pNtWaitForSingleObject(ts, FALSE, &zero) == STATUS_WAIT_0 && pNtWaitForSingleObject(tn, FALSE, &zero) == STATUS_TIMEOUT); }
        /* signalling, handle information, duplication and closing take them too */
        CHECK(SetEvent(tn) && WaitForSingleObject(non, 0) == WAIT_OBJECT_0 && ResetEvent(tn) && WaitForSingleObject(non, 0) == WAIT_TIMEOUT);
        DWORD fl = 0xdead; HANDLE dup = NULL;
        CHECK(SetHandleInformation(tn, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) && GetHandleInformation(non, &fl) && fl == HANDLE_FLAG_INHERIT);
        CHECK(SetHandleInformation(non, HANDLE_FLAG_INHERIT, 0) && GetHandleInformation(tn, &fl) && fl == 0);
        CHECK(DuplicateHandle(GetCurrentProcess(), ts, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && dup && !((ULONG_PTR)dup & 3));
        CHECK(WaitForSingleObject(dup, 0) == WAIT_OBJECT_0);
        CHECK(CloseHandle((HANDLE)((ULONG_PTR)dup | tag)));
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(dup, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);   /* it is closed */
        SetLastError(0xdeadbeef); CHECK(!CloseHandle((HANDLE)tag) && GetLastError() == ERROR_INVALID_HANDLE);
    }
    CloseHandle(sig); CloseHandle(non);
}

static void test_wait_multiple(void)
{
    HANDLE ev[MAXIMUM_WAIT_OBJECTS + 1];
    for (int i = 0; i <= MAXIMUM_WAIT_OBJECTS; i++) ev[i] = CreateEventW(NULL, i == 0, TRUE, NULL);
    /* the lowest signaled index wins; the others are untouched */
    CHECK(WaitForMultipleObjects(MAXIMUM_WAIT_OBJECTS, ev, FALSE, 0) == WAIT_OBJECT_0);
    CHECK(WaitForMultipleObjects(MAXIMUM_WAIT_OBJECTS, ev, FALSE, 0) == WAIT_OBJECT_0);   /* manual */
    ResetEvent(ev[0]);
    int order_ok = 1;
    for (int i = 1; i < MAXIMUM_WAIT_OBJECTS; i++) if (WaitForMultipleObjects(MAXIMUM_WAIT_OBJECTS, ev, FALSE, 0) != WAIT_OBJECT_0 + (DWORD)i) order_ok = 0;
    CHECK(order_ok);
    CHECK(WaitForMultipleObjects(MAXIMUM_WAIT_OBJECTS, ev, FALSE, 0) == WAIT_TIMEOUT);
    /* parameter errors */
    SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(0, ev, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(MAXIMUM_WAIT_OBJECTS + 1, ev, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjectsEx(MAXIMUM_WAIT_OBJECTS + 1, ev, TRUE, 0, TRUE) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER);
    /* pseudo handles are not allowed here, at any index */
    HANDLE h2[2] = { ev[1], GetCurrentThread() };
    SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(2, h2, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    h2[1] = GetCurrentProcess();
    SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(2, h2, TRUE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    h2[1] = (HANDLE)0xdeadbee0;
    SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(2, h2, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    /* wait-all: the same object twice is invalid (STATUS_INVALID_PARAMETER_MIX) */
    HANDLE dup = NULL; DuplicateHandle(GetCurrentProcess(), ev[2], GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
    HANDLE d[2] = { ev[2], dup };
    SetEvent(ev[2]);
    SetLastError(0xdeadbeef); CHECK(WaitForMultipleObjects(2, d, TRUE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(WaitForMultipleObjects(2, d, FALSE, 0) == WAIT_OBJECT_0);   /* wait-any allows it */
    CloseHandle(dup);

    /* wait-all is all or nothing: a signaled auto-reset event is not consumed while the
     * semaphore is empty */
    HANDLE sem = CreateSemaphoreW(NULL, 0, 10, NULL);
    HANDLE all[2] = { ev[3], sem };
    SetEvent(ev[3]);
    CHECK(WaitForMultipleObjects(2, all, TRUE, 0) == WAIT_TIMEOUT);
    CHECK(WaitForMultipleObjects(2, all, TRUE, 50) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(ev[3], 0) == WAIT_OBJECT_0);   /* still signaled until now */
    SetEvent(ev[3]); ReleaseSemaphore(sem, 2, NULL);
    CHECK(WaitForMultipleObjects(2, all, TRUE, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(ev[3], 0) == WAIT_TIMEOUT);    /* both consumed */
    LONG prev; ReleaseSemaphore(sem, 1, &prev); CHECK(prev == 1);
    CloseHandle(sem);
    /* a blocked wait-all completes when the last object is signaled by another thread */
    for (int i = 0; i <= MAXIMUM_WAIT_OBJECTS; i++) ResetEvent(ev[i]);
    for (int i = 0; i < MAXIMUM_WAIT_OBJECTS; i++) if (i != 5) SetEvent(ev[i]);
    CHECK(WaitForMultipleObjects(MAXIMUM_WAIT_OBJECTS, ev, TRUE, 30) == WAIT_TIMEOUT);
    for (int i = 0; i <= MAXIMUM_WAIT_OBJECTS; i++) CloseHandle(ev[i]);
}

/* bug (global-lock version): wait-all with the same handle twice decremented a semaphore twice */
static void test_wait_all_dup_semaphore(void)
{
    HANDLE s = CreateSemaphoreW(NULL, 1, 10, NULL);
    HANDLE d[2] = { s, s };
    CHECK(WaitForMultipleObjects(2, d, TRUE, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(WaitForSingleObject(s, 0) == WAIT_OBJECT_0);
    CloseHandle(s);
}

/* bug: the thread whose signal completed a wait-all published the result and only then released
 * the other objects' locks (and read the waiter's wait block): the woken waiter could close the
 * handles, freeing those objects under it (a crash in wake_all_try at thread exit). Threads that
 * exit at once, a wait-all on them, then closing the handles at once. */
static DWORD WINAPI set_events_rev(void *p) { HANDLE *ev = p; for (int i = 3; i >= 0; i--) SetEvent(ev[i]); return 0; }
static DWORD WINAPI exit_seven(void *p) { WaitForSingleObject(p, INFINITE); return 7; }
static void test_wait_all_close_race(void)
{
    enum { N = 4 };
    for (int round = 0; round < 400; round++) {
        HANDLE th[N], go = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < N; i++) th[i] = CreateThread(NULL, 0, exit_seven, go, 0, NULL);
        Sleep(round & 1);
        SetEvent(go);   /* they exit together while the wait is queued */
        CHECK(WaitForMultipleObjects(N, th, TRUE, 5000) == WAIT_OBJECT_0);
        CloseHandle(go);
        DWORD code = 0;
        CHECK(GetExitCodeThread(th[N - 1], &code) && code == 7);
        for (int i = 0; i < N; i++) CloseHandle(th[i]);
    }
    /* the same with events set by a thread while the waiter closes them right after its wait */
    for (int round = 0; round < 400; round++) {
        HANDLE ev[N];
        for (int i = 0; i < N; i++) ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE t = CreateThread(NULL, 0, set_events_rev, ev, 0, NULL);
        CHECK(WaitForMultipleObjects(N, ev, TRUE, 5000) == WAIT_OBJECT_0);
        WaitForSingleObject(t, 5000); CloseHandle(t);
        for (int i = 0; i < N; i++) CloseHandle(ev[i]);
    }
}

/* bug: a name stayed in the namespace while references outlived the handles (a waiting thread, the timer
 * thread firing it): Windows removes it when the last handle closes - OpenX fails with ERROR_FILE_NOT_FOUND
 * and CreateX makes a new object */
static DWORD WINAPI wait_half_second(void *p) { return WaitForSingleObject((HANDLE)p, 600); }
static void test_name_ends_with_last_handle(void)
{
    for (int kind = 0; kind < 2; kind++) {
        const WCHAR *nm = kind ? L"tt_lastclose_event" : L"tt_lastclose_timer";
        HANDLE h = kind ? CreateEventW(NULL, TRUE, FALSE, nm) : CreateWaitableTimerW(NULL, TRUE, nm);
        CHECK(h && GetLastError() == 0);
        HANDLE w = CreateThread(NULL, 0, wait_half_second, h, 0, NULL);
        Sleep(100);   /* it waits on the object now */
        CHECK(CloseHandle(h));
        SetLastError(0xdeadbeef);
        HANDLE o = kind ? OpenEventW(EVENT_ALL_ACCESS, FALSE, nm) : OpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, nm);
        CHECK(!o && GetLastError() == ERROR_FILE_NOT_FOUND);
        if (o) CloseHandle(o);
        HANDLE n = kind ? CreateEventW(NULL, TRUE, FALSE, nm) : CreateWaitableTimerW(NULL, TRUE, nm);
        CHECK(n && GetLastError() == 0);   /* a new object, not the one the thread waits on */
        if (kind) SetEvent(n);
        else { LARGE_INTEGER due; due.QuadPart = -1; SetWaitableTimer(n, &due, 0, NULL, NULL, FALSE); }
        CHECK(WaitForSingleObject(n, 1000) == WAIT_OBJECT_0);
        DWORD r = 0;
        CHECK(WaitForSingleObject(w, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(w, &r) && r == WAIT_TIMEOUT);
        CloseHandle(w); CloseHandle(n);
        o = kind ? OpenEventW(EVENT_ALL_ACCESS, FALSE, nm) : OpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, nm);
        CHECK(!o && GetLastError() == ERROR_FILE_NOT_FOUND);
    }
    /* a named section whose view outlives the handle (it held no reference before either) */
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, L"tt_lastclose_map");
    char *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(v != NULL);
    HANDLE m2 = OpenFileMappingW(FILE_MAP_READ, FALSE, L"tt_lastclose_map");   /* two handles: still named after one closes */
    CHECK(m2 != NULL);
    CloseHandle(m);
    HANDLE m3 = OpenFileMappingW(FILE_MAP_READ, FALSE, L"tt_lastclose_map");
    CHECK(m3 != NULL); if (m3) CloseHandle(m3);
    CloseHandle(m2);
    SetLastError(0xdeadbeef);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"tt_lastclose_map") && GetLastError() == ERROR_FILE_NOT_FOUND);
    if (v) { v[0] = 'x'; CHECK(v[0] == 'x'); UnmapViewOfFile(v); }
    m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, L"tt_lastclose_map");
    CHECK(m && GetLastError() == 0);
    if (m) { char *v2 = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0); CHECK(v2 && v2[0] == 0); if (v2) UnmapViewOfFile(v2); CloseHandle(m); }
}

/* ------------------------------------------------------------------ SignalObjectAndWait */

static HANDLE g_ready, g_pulse;
static DWORD WINAPI pulser(void *p)
{
    int n = (int)(ULONG_PTR)p;
    for (int i = 0; i < n; i++) { WaitForSingleObject(g_ready, INFINITE); PulseEvent(g_pulse); }
    return 0;
}

/* bug: TerminateThread left the terminated thread's wait entries on the objects' wait lists, so the
 * dead thread kept consuming SetEvent/ReleaseSemaphore signals and was handed mutexes (which then were
 * never abandoned). Windows takes a terminated thread out of its wait. */
struct multi_arg { HANDLE h[3]; DWORD n; BOOL all; HANDLE sig; };
static DWORD WINAPI multi_wait_thread(void *p)
{
    struct multi_arg *a = p;
    if (a->sig) return SignalObjectAndWait(a->sig, a->h[0], INFINITE, FALSE);
    return WaitForMultipleObjects(a->n, a->h, a->all, INFINITE);
}
static DWORD WINAPI own_and_block_thread(void *p)
{
    HANDLE *h = p;   /* h[0] mutex, h[1] ready event */
    WaitForSingleObject(h[0], INFINITE);
    SetEvent(h[1]);
    Sleep(INFINITE);
    return 0;
}
static void kill_thread(HANDLE t, DWORD code)
{
    DWORD ec = 0;
    CHECK(TerminateThread(t, code));
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &ec) && ec == code);
    CloseHandle(t);
}
static void test_terminated_waiter(void)
{
    volatile LONG woken = 0;
    struct waiter_arg a, live;
    HANDLE t, lt;

    /* auto-reset event: the signal stays for the next waiter */
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, NULL);
    start_waiters(e, 1, INFINITE, &woken, &a, &t);
    kill_thread(t, 7);
    CHECK(SetEvent(e));
    CHECK(WaitForSingleObject(e, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(e, 0) == WAIT_TIMEOUT);
    /* a live waiter queued behind the dead one gets it */
    start_waiters(e, 1, INFINITE, &woken, &a, &t);
    start_waiters(e, 1, 5000, &woken, &live, &lt);
    kill_thread(t, 8);
    CHECK(SetEvent(e));
    join(lt);
    CHECK(live.result == WAIT_OBJECT_0 && woken == 1);
    CHECK(WaitForSingleObject(e, 0) == WAIT_TIMEOUT);
    /* PulseEvent reaches nobody, and leaves the event unsignaled */
    start_waiters(e, 1, INFINITE, &woken, &a, &t);
    kill_thread(t, 9);
    CHECK(PulseEvent(e) && WaitForSingleObject(e, 0) == WAIT_TIMEOUT);

    /* semaphore: the unit is not taken */
    HANDLE s = CreateSemaphoreA(NULL, 0, 4, NULL);
    LONG prev = -1;
    start_waiters(s, 1, INFINITE, &woken, &a, &t);
    kill_thread(t, 1);
    CHECK(ReleaseSemaphore(s, 1, &prev) && prev == 0);
    CHECK(ReleaseSemaphore(s, 1, &prev) && prev == 1);            /* still there */
    CHECK(WaitForSingleObject(s, 0) == WAIT_OBJECT_0 && WaitForSingleObject(s, 0) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(s, 0) == WAIT_TIMEOUT);

    /* mutex: a terminated waiter is not handed the mutex */
    HANDLE m = CreateMutexA(NULL, TRUE, NULL);
    start_waiters(m, 1, INFINITE, &woken, &a, &t);
    kill_thread(t, 2);
    CHECK(ReleaseMutex(m));
    start_waiters(m, 1, 2000, &woken, &live, &lt);                  /* another thread: free, and not abandoned */
    join(lt);
    CHECK(live.result == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(m, 0) == WAIT_ABANDONED_0 && ReleaseMutex(m));   /* ...and that thread ended owning it */

    /* a mutex owned by a terminated thread is abandoned: the next waiter gets WAIT_ABANDONED once */
    HANDLE ob[2] = { m, CreateEventA(NULL, FALSE, FALSE, NULL) };
    t = thread(own_and_block_thread, ob);
    CHECK(WaitForSingleObject(ob[1], 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(m, 0) == WAIT_TIMEOUT);
    start_waiters(m, 1, 5000, &woken, &live, &lt);                  /* a waiter blocked on it is woken by the termination */
    kill_thread(t, 3);
    CHECK(WaitForSingleObject(lt, 5000) == WAIT_OBJECT_0 && live.result == WAIT_ABANDONED_0);
    CloseHandle(lt);
    CHECK(WaitForSingleObject(m, 1000) == WAIT_ABANDONED_0);        /* the waiter thread ended owning it: abandoned again */
    CHECK(ReleaseMutex(m));
    CHECK(WaitForSingleObject(m, 0) == WAIT_OBJECT_0 && ReleaseMutex(m));   /* a clean release clears it */
    SetLastError(0xdeadbeef); CHECK(!ReleaseMutex(m) && GetLastError() == ERROR_NOT_OWNER);

    /* wait-all and wait-any over several objects, and SignalObjectAndWait */
    HANDLE e2 = CreateEventA(NULL, FALSE, FALSE, NULL);
    struct multi_arg ma = { { e, e2, s }, 3, TRUE, NULL };
    t = thread(multi_wait_thread, &ma); wait_queued(t, 3);
    kill_thread(t, 4);
    CHECK(SetEvent(e) && SetEvent(e2) && ReleaseSemaphore(s, 1, NULL));
    CHECK(WaitForSingleObject(e, 0) == WAIT_OBJECT_0 && WaitForSingleObject(e2, 0) == WAIT_OBJECT_0 && WaitForSingleObject(s, 0) == WAIT_OBJECT_0);
    ma.all = FALSE;
    t = thread(multi_wait_thread, &ma); wait_queued(t, 3);
    kill_thread(t, 5);
    CHECK(ReleaseSemaphore(s, 1, NULL) && SetEvent(e2) && SetEvent(e));
    CHECK(WaitForSingleObject(e, 0) == WAIT_OBJECT_0 && WaitForSingleObject(e2, 0) == WAIT_OBJECT_0 && WaitForSingleObject(s, 0) == WAIT_OBJECT_0);
    ma.sig = e2; ma.h[0] = e;
    t = thread(multi_wait_thread, &ma); wait_queued(t, 1);
    kill_thread(t, 6);
    CHECK(WaitForSingleObject(e2, 0) == WAIT_OBJECT_0);             /* its signal happened */
    CHECK(SetEvent(e) && WaitForSingleObject(e, 0) == WAIT_OBJECT_0);

    /* many terminated waiters in front of one live waiter */
    HANDLE ts[8]; struct waiter_arg as[8];
    start_waiters(s, 8, INFINITE, &woken, as, ts);
    woken = 0;
    start_waiters(s, 1, 5000, &woken, &live, &lt);
    for (int i = 0; i < 8; i++) kill_thread(ts[i], 100 + i);
    CHECK(ReleaseSemaphore(s, 1, &prev) && prev == 0);
    join(lt);
    CHECK(live.result == WAIT_OBJECT_0 && woken == 1 && WaitForSingleObject(s, 0) == WAIT_TIMEOUT);

    /* a thread terminated before it ever ran (CREATE_SUSPENDED), and one that ended by itself: no effect on waits */
    t = CreateThread(NULL, 0, wait_thread, &a, CREATE_SUSPENDED, NULL);
    kill_thread(t, 11);
    CHECK(SetEvent(e) && WaitForSingleObject(e, 0) == WAIT_OBJECT_0);
    SetLastError(0xdeadbeef); CHECK(!TerminateThread(e, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(e); CloseHandle(e2); CloseHandle(s); CloseHandle(m); CloseHandle(ob[1]);
}

/* bug: a wait inside a wait (a sent message's window procedure waiting while its thread sits in
 * MsgWaitForMultipleObjects) made the thread forget the outer wait: terminated afterwards, or inside the inner
 * wait, it kept the outer entries queued and took the next signal. */
static HANDLE mw_ev, mw_inner, mw_ready;
static HWND mw_hwnd;
static volatile LONG mw_in_handler;
static LRESULT CALLBACK mw_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP) {
        InterlockedIncrement(&mw_in_handler);
        HANDLE two[2] = { mw_inner, mw_ready };              /* the nested wait (two objects: the test can tell it from the outer one) */
        WaitForMultipleObjects(2, two, FALSE, w ? INFINITE : 50);
        return 7;
    }
    return DefWindowProcA(h, m, w, l);
}
static DWORD WINAPI mw_thread(void *p)
{
    (void)p;
    mw_hwnd = CreateWindowExA(0, "tt_sync_msgwait", "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    SetEvent(mw_ready);
    for (;;) {
        DWORD r = MsgWaitForMultipleObjects(1, &mw_ev, FALSE, INFINITE, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0) return 1;
        MSG msg; while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    }
}
static void test_terminated_nested_waiter(void)
{
    WNDCLASSA wc; memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = mw_proc; wc.lpszClassName = "tt_sync_msgwait"; wc.hInstance = GetModuleHandleA(NULL);
    CHECK(RegisterClassA(&wc));
    mw_ev = CreateEventA(NULL, FALSE, FALSE, NULL); mw_inner = CreateEventA(NULL, FALSE, FALSE, NULL); mw_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int inside = 0; inside <= 1; inside++) {
        mw_hwnd = NULL; mw_in_handler = 0;
        HANDLE t = thread(mw_thread, NULL);
        CHECK(WaitForSingleObject(mw_ready, 10000) == WAIT_OBJECT_0 && mw_hwnd != NULL);
        wait_queued(t, 1);
        if (!inside) {   /* terminated after the nested wait ended: back in the outer wait */
            CHECK(SendMessageA(mw_hwnd, WM_APP, 0, 0) == 7 && mw_in_handler == 1);
            wait_queued(t, 1);
        } else {         /* terminated inside the nested wait */
            CHECK(SendNotifyMessageA(mw_hwnd, WM_APP, 1, 0));
            for (int i = 0; i < 5000 && !mw_in_handler; i++) Sleep(1);
            CHECK(mw_in_handler == 1);
            wait_queued(t, 2);
        }
        CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT);
        kill_thread(t, 20 + inside);
        /* neither wait of the dead thread takes a signal */
        CHECK(SetEvent(mw_ev) && SetEvent(mw_inner));
        CHECK(WaitForSingleObject(mw_ev, 0) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(mw_inner, 0) == WAIT_OBJECT_0);
        /* and a live waiter behind it gets the next one */
        volatile LONG woken = 0; struct waiter_arg live; HANDLE lt;
        start_waiters(mw_ev, 1, 5000, &woken, &live, &lt);
        CHECK(SetEvent(mw_ev));
        join(lt);
        CHECK(live.result == WAIT_OBJECT_0 && WaitForSingleObject(mw_ev, 0) == WAIT_TIMEOUT);
    }
    CloseHandle(mw_ev); CloseHandle(mw_inner); CloseHandle(mw_ready);
}

static void test_signal_and_wait(void)
{
    SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(NULL, NULL, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE e0 = CreateEventW(NULL, FALSE, FALSE, NULL), e1 = CreateEventW(NULL, TRUE, TRUE, NULL);
    SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(e0, NULL, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(WaitForSingleObject(e0, 0) == WAIT_TIMEOUT);   /* nothing was signaled */
    SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(NULL, e0, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(SignalObjectAndWait(e0, e1, 0, FALSE) == WAIT_OBJECT_0);
    int ok = 1;
    for (int i = 0; i < 10000; i++) if (SignalObjectAndWait(e0, e0, 0, FALSE) != WAIT_OBJECT_0) ok = 0;
    CHECK(ok);
    CHECK(WaitForSingleObject(e0, 0) == WAIT_TIMEOUT);
    CHECK(ResetEvent(e1) && SignalObjectAndWait(e0, e1, 0, FALSE) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(e0, 0) == WAIT_OBJECT_0);   /* the signal happened */

    HANDLE s0 = CreateSemaphoreW(NULL, 0, 1, NULL), s1 = CreateSemaphoreW(NULL, 1, 1, NULL);
    CHECK(SignalObjectAndWait(s0, s1, 0, FALSE) == WAIT_OBJECT_0);
    ReleaseSemaphore(s1, 1, NULL);
    SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(s0, s1, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_TOO_MANY_POSTS);
    CHECK(WaitForSingleObject(s1, 0) == WAIT_OBJECT_0);   /* a failed signal waits for nothing */
    HANDLE m = CreateMutexW(NULL, FALSE, NULL);
    SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(m, e1, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_NOT_OWNER);
    CHECK(WaitForSingleObject(m, 0) == WAIT_OBJECT_0);
    CHECK(SignalObjectAndWait(m, m, 0, FALSE) == WAIT_OBJECT_0);   /* release, then take again */
    CHECK(ReleaseMutex(m));
    SetLastError(0xdeadbeef); CHECK(!ReleaseMutex(m) && GetLastError() == ERROR_NOT_OWNER);
    /* a thread handle cannot be signaled */
    HANDLE th = GetCurrentThread(), dupth;
    DuplicateHandle(GetCurrentProcess(), th, GetCurrentProcess(), &dupth, 0, FALSE, DUPLICATE_SAME_ACCESS);
    SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(dupth, e1, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(dupth);
    char path[MAX_PATH]; GetTempPathA(MAX_PATH, path); lstrcatA(path, "titania-sync-test.tmp");
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(f, f, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(f);

    /* the waiter is queued before the signal is visible: a PulseEvent provoked by the signal
     * always reaches it (bug: the global-lock version signaled first and then waited, so the
     * pulse could come before the wait) */
    g_ready = CreateEventW(NULL, FALSE, FALSE, NULL); g_pulse = CreateEventW(NULL, TRUE, FALSE, NULL);
    const int N = 300;
    HANDLE p = thread(pulser, (void *)(ULONG_PTR)N);
    int missed = 0;
    for (int i = 0; i < N; i++) if (SignalObjectAndWait(g_ready, g_pulse, 2000, FALSE) != WAIT_OBJECT_0) missed++;
    CHECK(missed == 0);
    join(p);
    CloseHandle(g_ready); CloseHandle(g_pulse);
    CloseHandle(e0); CloseHandle(e1); CloseHandle(s0); CloseHandle(s1); CloseHandle(m);
}

/* ------------------------------------------------------------------ APCs */

static volatile LONG apc_count;
static void CALLBACK count_apc(ULONG_PTR arg) { InterlockedIncrement(&apc_count); if (arg) ReleaseSemaphore((HANDLE)arg, 1, NULL); }
static DWORD WINAPI exit_now(void *p) { (void)p; return 0; }
static DWORD WINAPI alertable_waiter(void *p)
{
    HANDLE *h = p;
    DWORD r1 = WaitForMultipleObjectsEx(1, &h[0], TRUE, 5000, TRUE);   /* an APC interrupts it */
    DWORD r2 = WaitForSingleObjectEx(h[0], 5000, TRUE);                 /* the APC released the semaphore */
    return (r1 == WAIT_IO_COMPLETION && r2 == WAIT_OBJECT_0) ? 1 : 2;
}

static void test_apcs(void)
{
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), sig = CreateEventW(NULL, TRUE, TRUE, NULL);
    apc_count = 0;
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0));
    CHECK(apc_count == 0);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT && apc_count == 0);              /* not alertable */
    /* a queued APC comes before a signaled object, which stays signaled (Windows-run Wine kernel32/tests/file.c:3972) */
    CHECK(WaitForSingleObjectEx(sig, 0, TRUE) == WAIT_IO_COMPLETION && apc_count == 1);
    CHECK(WaitForSingleObjectEx(sig, 0, TRUE) == WAIT_OBJECT_0 && apc_count == 1);
    CHECK(WaitForSingleObjectEx(ev, 0, TRUE) == WAIT_TIMEOUT);
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0) && QueueUserAPC(count_apc, GetCurrentThread(), 0));
    CHECK(SleepEx(1000, TRUE) == WAIT_IO_COMPLETION && apc_count == 3);              /* all queued APCs run */
    CHECK(SleepEx(10, TRUE) == 0);
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0));
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && apc_count == 4);
    HANDLE all[2] = { ev, sig };
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0));
    CHECK(WaitForMultipleObjectsEx(2, all, TRUE, 1000, TRUE) == WAIT_IO_COMPLETION && apc_count == 5);
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0));
    CHECK(SignalObjectAndWait(sig, ev, 1000, TRUE) == WAIT_IO_COMPLETION && apc_count == 6);
    /* bug: NtDelayExecution ignored Alertable: queued APCs did not run and it slept the full
     * interval with STATUS_WAIT_0 instead of returning STATUS_USER_APC */
    {
        LONG (WINAPI *pNtDelayExecution)(BOOLEAN, const LARGE_INTEGER *) =
            (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDelayExecution");
        LARGE_INTEGER rel; rel.QuadPart = -10 * 1000 * 1000;   /* 1 s */
        CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0));
        DWORD t0 = GetTickCount();
        CHECK(pNtDelayExecution(TRUE, &rel) == 0xC0 /* STATUS_USER_APC */ && apc_count == 7 && GetTickCount() - t0 < 500);
        CHECK(QueueUserAPC(count_apc, GetCurrentThread(), 0));
        rel.QuadPart = -10 * 1000 * 20;   /* 20 ms, not alertable: the APC stays queued */
        CHECK(pNtDelayExecution(FALSE, &rel) == 0 && apc_count == 7);
        CHECK(pNtDelayExecution(TRUE, &rel) == 0xC0 && apc_count == 8);
        CHECK(pNtDelayExecution(TRUE, &rel) == 0);   /* nothing queued: sleeps, STATUS_WAIT_0 */
    }
    /* failures */
    SetLastError(0xdeadbeef); CHECK(!QueueUserAPC(count_apc, (HANDLE)0xdeadbee0, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!QueueUserAPC(count_apc, ev, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE t = thread(exit_now, NULL); WaitForSingleObject(t, 5000);
    SetLastError(0xdeadbeef); CHECK(!QueueUserAPC(count_apc, t, 0) && GetLastError() == ERROR_GEN_FAILURE);
    CloseHandle(t);
    /* an APC from another thread interrupts a blocked alertable wait */
    HANDLE sems[1] = { CreateSemaphoreW(NULL, 0, 1, NULL) };
    t = thread(alertable_waiter, sems); wait_queued(t, 1);
    CHECK(QueueUserAPC(count_apc, t, (ULONG_PTR)sems[0]));
    DWORD code = 0; WaitForSingleObject(t, 10000); GetExitCodeThread(t, &code); CloseHandle(t);
    CHECK(code == 1);
    CloseHandle(sems[0]); CloseHandle(ev); CloseHandle(sig);
}

/* ------------------------------------------------------------------ waitable timers */

static volatile LONG timer_apc_calls; static void *timer_apc_arg; static DWORD timer_apc_high;
static void CALLBACK timer_apc(void *arg, DWORD low, DWORD high) { (void)low; timer_apc_arg = arg; timer_apc_high = high; InterlockedIncrement(&timer_apc_calls); }

static int cmp_ll(const void *a, const void *b) { LONGLONG x = *(const LONGLONG *)a, y = *(const LONGLONG *)b; return x < y ? -1 : x > y; }
/* high-resolution timers fire on time: frame limiters (4Classic's FpsLock) sleep on one per frame. Bug:
 * the timer thread kept the kernel's default 50 us timer slack, so expiries were ~70 us late (median; a
 * 280 Hz limiter reached 274 fps). Any slack or a coarser timer makes every wait late; so does a loaded
 * machine (load above the CPU count: medians of 850 us, uniform 130 us series seen), which is told apart
 * by a control interleaved with the waits: after each wait this thread polls QPC for 1 ms, and a poll
 * gap over 250 us is this thread losing the CPU. A series of 101 waits passes with its tenth percentile
 * under 50 us; one at 50 us or more fails unless its control saw the load (3 or more preempted
 * windows); up to eight series. Only series that were all loaded give no verdict (a note the runner
 * prints). */
static void test_timer_precision(void)
{
    HANDLE t = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    CHECK(t != NULL);
    LARGE_INTEGER f, a, b, due; QueryPerformanceFrequency(&f);
    LONGLONG late[101], early = 0, gap = f.QuadPart / 4000, win = f.QuadPart / 1000;
    int good = 0, bad = 0;
    for (int run = 0; run < 8 && !good && !bad; run++) {
        int preempted = 0;
        for (int i = 0; i < 101; i++) {
            due.QuadPart = -20000;   /* 2 ms */
            QueryPerformanceCounter(&a);
            CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE));
            CHECK(WaitForSingleObject(t, 1000) == WAIT_OBJECT_0);
            QueryPerformanceCounter(&b);
            late[i] = (b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart - 2000;   /* microseconds */
            LARGE_INTEGER p = b, q; int lost = 0;   /* the control */
            do { QueryPerformanceCounter(&q); if (q.QuadPart - p.QuadPart > gap) lost = 1; p = q; } while (q.QuadPart - b.QuadPart < win);
            preempted += lost;
        }
        qsort(late, 101, sizeof *late, cmp_ll);
        printf("high-resolution timer: median %lld us late, min %lld, p10 %lld, p25 %lld; control: preempted in %d of 101 ms\n",
               late[50], late[0], late[10], late[25], preempted);
        if (late[0] < 0) early = late[0];
        if (late[10] < 50) good = 1;
        else if (preempted < 3) bad = 1;   /* late without load: slack or a coarse timer */
    }
    CHECK(early == 0);   /* never early */
    CHECK(!bad);         /* p10 60-78 us with the default slack, ~990 us with 1 ms */
    if (!good && !bad) printf("note: high-resolution timer precision: no verdict, every series loaded\n");
    CloseHandle(t);
}

static void test_timers(void)
{
    LARGE_INTEGER due;
    SetLastError(0xdeadbeef);
    HANDLE t = CreateWaitableTimerW(NULL, TRUE, NULL);   /* manual-reset (notification) */
    CHECK(t != NULL);
    SetLastError(0xdeadbeef); CHECK(!CreateWaitableTimerExW(NULL, NULL, 0x100, TIMER_ALL_ACCESS) && GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE hr = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    CHECK(hr != NULL); CloseHandle(hr);
    CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT);   /* created unsignaled */
    due.QuadPart = -500000;   /* 50 ms */
    SetLastError(0xdeadbeef);
    DWORD t0 = GetTickCount();
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE) && GetLastError() == ERROR_SUCCESS);   /* success clears it (Windows 10.0.26100) */
    CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
    DWORD dt = GetTickCount() - t0;
    CHECK(dt >= 40 && dt < 1000);
    CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0);   /* manual: stays signaled */
    /* CancelWaitableTimer leaves the state alone; SetWaitableTimer resets it */
    CHECK(CancelWaitableTimer(t) && WaitForSingleObject(t, 0) == WAIT_OBJECT_0);
    due.QuadPart = -10000000;
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE) && WaitForSingleObject(t, 0) == WAIT_TIMEOUT);
    /* bug: CancelWaitableTimer did nothing, the armed timer fired anyway */
    due.QuadPart = -1000000;   /* 100 ms */
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE) && CancelWaitableTimer(t));
    CHECK(WaitForSingleObject(t, 300) == WAIT_TIMEOUT);
    /* bug: re-arming started a second timer thread, so the old due time fired too */
    due.QuadPart = -500000;
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE));
    due.QuadPart = -4000000;   /* 400 ms replaces 50 ms */
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE));
    CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
    /* absolute due time (UTC FILETIME) */
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    due.QuadPart = (LONGLONG)(((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime) + 500000;
    CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE) && WaitForSingleObject(t, 0) == WAIT_TIMEOUT);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
    /* resume is not supported: TRUE with ERROR_NOT_SUPPORTED */
    due.QuadPart = -10000000;
    SetLastError(0xdeadbeef); CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, TRUE) && GetLastError() == ERROR_NOT_SUPPORTED);
    CHECK(CancelWaitableTimer(t));

    /* failures */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0xdeadbeef); CHECK(!SetWaitableTimer((HANDLE)0xdeadbee0, &due, 0, NULL, NULL, FALSE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!SetWaitableTimer(ev, &due, 0, NULL, NULL, FALSE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!SetWaitableTimer(t, &due, -1, NULL, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!CancelWaitableTimer((HANDLE)0xdeadbee0) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!CancelWaitableTimer(ev) && GetLastError() == ERROR_INVALID_HANDLE);
    /* bug: timers were events, so SetEvent/ResetEvent accepted them */
    SetLastError(0xdeadbeef); CHECK(!SetEvent(t) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(SignalObjectAndWait(t, ev, 0, FALSE) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(t);

    /* a synchronization timer auto-resets; periodic, drift-free; in a wait-any with an event */
    t = CreateWaitableTimerA(NULL, FALSE, NULL);
    due.QuadPart = -200000;   /* 20 ms, then every 20 ms */
    t0 = GetTickCount();
    CHECK(SetWaitableTimer(t, &due, 20, NULL, NULL, FALSE));
    HANDLE any[2] = { ev, t };
    int got = 0;
    for (int i = 0; i < 10; i++) if (WaitForMultipleObjects(2, any, FALSE, 1000) == WAIT_OBJECT_0 + 1) got++;
    dt = GetTickCount() - t0;
    CHECK(got == 10);
    CHECK(dt >= 180 && dt < 1500);
    CHECK(CancelWaitableTimer(t));
    WaitForSingleObject(t, 0);
    CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT);   /* cancelled: no more periods */
    /* the completion routine runs as an APC in the arming thread, in an alertable wait */
    timer_apc_calls = 0;
    due.QuadPart = -300000;
    CHECK(SetWaitableTimer(t, &due, 0, timer_apc, (void *)0x1234, FALSE));
    CHECK(WaitForSingleObject(t, 1000) == WAIT_OBJECT_0 && timer_apc_calls == 0);   /* not alertable */
    CHECK(SleepEx(1000, TRUE) == WAIT_IO_COMPLETION);
    CHECK(timer_apc_calls == 1 && timer_apc_arg == (void *)0x1234 && timer_apc_high != 0);
    /* a periodic timer closed while armed stops (no crash, no more APCs) */
    due.QuadPart = -100000;
    CHECK(SetWaitableTimer(t, &due, 5, timer_apc, NULL, FALSE));
    CloseHandle(t);
    Sleep(50); SleepEx(0, TRUE);
    LONG calls = timer_apc_calls;
    Sleep(50);
    CHECK(SleepEx(0, TRUE) == 0 && timer_apc_calls == calls);
    CloseHandle(ev);
}

/* ------------------------------------------------------------------ far, "never" and absolute due times */

static LONGLONG cpu_100ns(void)
{
    FILETIME c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    return (LONGLONG)(((ULONGLONG)k.dwHighDateTime << 32 | k.dwLowDateTime) + ((ULONGLONG)u.dwHighDateTime << 32 | u.dwLowDateTime));
}
static LONGLONG ft_now(void) { FILETIME f; GetSystemTimeAsFileTime(&f); return (LONGLONG)((ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime); }
static volatile LONG tp_timer_calls, tp_wait_calls; static volatile DWORD tp_wait_result, tp_timer_tick;
static void CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_TIMER t) { (void)i; (void)ctx; (void)t; tp_timer_tick = GetTickCount(); InterlockedIncrement(&tp_timer_calls); }
static void CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)ctx; (void)w; tp_wait_result = r; InterlockedIncrement(&tp_wait_calls); }
static volatile LONG tq_calls;
static void CALLBACK tq_cb(void *ctx, BOOLEAN fired) { (void)ctx; (void)fired; InterlockedIncrement(&tq_calls); }
/* Windows: a due time too far to ever come (INT64_MIN, +-INT64_MAX, centuries) never expires: the timer stays
 * armed, unsignaled, no completion routine, no callback, and nothing spins. Bugs (audit2 9.10/9.11): the ns
 * arithmetic negated INT64_MIN and wrapped, so "never" fired at once; a due time ~250 years out made the
 * threadpool's timer thread spin a core (its CLOCK_REALTIME wait deadline wrapped negative); a SetThreadpoolWait
 * timeout of 2^32 ms + 1 ms was truncated to 1 ms. -8e16 (253 years) is that spinning value. */
static void test_timer_far_due(void)
{
    typedef LONG (WINAPI *NtSetTimer_t)(HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
    NtSetTimer_t pNtSetTimer = (NtSetTimer_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetTimer");
    CHECK(pNtSetTimer != NULL);
    const LONGLONG never[] = { (LONGLONG)0x8000000000000000ULL, -0x7FFFFFFFFFFFFFFFLL, 0x7FFFFFFFFFFFFFFFLL,
                               -80000000000000000LL, 0x7000000000000000LL /* year ~ 58000 */ };
    const int nn = sizeof never / sizeof never[0];
    HANDLE t = CreateWaitableTimerW(NULL, TRUE, NULL);
    for (int i = 0; i < nn; i++) {
        LARGE_INTEGER due; due.QuadPart = never[i];
        timer_apc_calls = 0;
        CHECK(SetWaitableTimer(t, &due, 0, timer_apc, NULL, FALSE));
        if (WaitForSingleObject(t, 100) != WAIT_TIMEOUT) { printf("FAIL: SetWaitableTimer(%#llx) fired\n", (unsigned long long)never[i]); fails++; }
        CHECK(SleepEx(0, TRUE) == 0 && timer_apc_calls == 0);
        /* periodic too; NtSetTimer the same */
        CHECK(SetWaitableTimer(t, &due, 5, NULL, NULL, FALSE) && WaitForSingleObject(t, 30) == WAIT_TIMEOUT);
        if (pNtSetTimer) {
            BOOLEAN prev = 0xcc;
            CHECK(pNtSetTimer(t, &due, NULL, NULL, FALSE, 0, &prev) == 0 && prev == FALSE);
            CHECK(WaitForSingleObject(t, 30) == WAIT_TIMEOUT);
        }
    }
    CHECK(CancelWaitableTimer(t));
    /* the near ends still fire: -1 (100 ns), 0 (absolute: the past), 1 (1601) */
    const LONGLONG soon[] = { -1, 0, 1 };
    for (int i = 0; i < 3; i++) {
        LARGE_INTEGER due; due.QuadPart = soon[i];
        CHECK(SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE) && WaitForSingleObject(t, 1000) == WAIT_OBJECT_0);
    }
    CloseHandle(t);

    /* threadpool timers: no callback, still set, no spinning */
    PTP_TIMER pt = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    CHECK(pt != NULL);
    tp_timer_calls = 0;
    for (int i = 0; i < nn; i++) {
        FILETIME f; f.dwLowDateTime = (DWORD)never[i]; f.dwHighDateTime = (DWORD)((ULONGLONG)never[i] >> 32);
        SetThreadpoolTimer(pt, &f, i & 1 ? 10 : 0, 0);
        Sleep(60);
        CHECK(IsThreadpoolTimerSet(pt));
    }
    if (tp_timer_calls) { printf("FAIL: a never-due threadpool timer ran %ld callbacks\n", tp_timer_calls); fails++; }
    {   /* the spinning one (-8e16) armed alone: 300 ms of process CPU time stays low */
        FILETIME f; LONGLONG v = -80000000000000000LL; f.dwLowDateTime = (DWORD)v; f.dwHighDateTime = (DWORD)((ULONGLONG)v >> 32);
        SetThreadpoolTimer(pt, &f, 0, 0);
        LONGLONG c0 = cpu_100ns();
        Sleep(300);
        LONGLONG used = cpu_100ns() - c0;
        if (used > 1000000) { printf("FAIL: %lld ms of CPU time in 300 ms with a far threadpool timer (spinning)\n", used / 10000); fails++; }
    }
    SetThreadpoolTimer(pt, NULL, 0, 0);
    CHECK(!IsThreadpoolTimerSet(pt));
    {   /* the near end: -1 fires */
        FILETIME f; f.dwLowDateTime = 0xFFFFFFFF; f.dwHighDateTime = 0xFFFFFFFF;
        SetThreadpoolTimer(pt, &f, 0, 0);
        for (int i = 0; i < 100 && !tp_timer_calls; i++) Sleep(10);
        CHECK(tp_timer_calls == 1);
    }
    WaitForThreadpoolTimerCallbacks(pt, FALSE);
    CloseThreadpoolTimer(pt);

    /* SetThreadpoolWait: 2^32 ms + 1 ms, exactly 0xFFFFFFFF ms and "never" do not time out early; the wait stays
     * armed (the event still runs the callback with WAIT_OBJECT_0) */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_WAIT w = CreateThreadpoolWait(tp_wait_cb, NULL, NULL);
    const LONGLONG long_to[] = { -(0x100000000LL + 1) * 10000, -0xFFFFFFFFLL * 10000, (LONGLONG)0x8000000000000000ULL, 0x7FFFFFFFFFFFFFFFLL };
    for (int i = 0; i < 4; i++) {
        FILETIME f; f.dwLowDateTime = (DWORD)long_to[i]; f.dwHighDateTime = (DWORD)((ULONGLONG)long_to[i] >> 32);
        tp_wait_calls = 0; tp_wait_result = 0xdead;
        SetThreadpoolWait(w, ev, &f);
        Sleep(150);
        if (tp_wait_calls) { printf("FAIL: SetThreadpoolWait timeout %#llx ran early (%#lx)\n", (unsigned long long)long_to[i], tp_wait_result); fails++; }
        SetEvent(ev);
        for (int j = 0; j < 200 && !tp_wait_calls; j++) Sleep(5);
        CHECK(tp_wait_calls == 1 && tp_wait_result == WAIT_OBJECT_0);
        WaitForThreadpoolWaitCallbacks(w, FALSE);
    }
    {   /* the near ends: -1 and the absolute 0 time out at once */
        const LONGLONG near_to[] = { -1, 0 };
        for (int i = 0; i < 2; i++) {
            FILETIME f; f.dwLowDateTime = (DWORD)near_to[i]; f.dwHighDateTime = (DWORD)((ULONGLONG)near_to[i] >> 32);
            tp_wait_calls = 0; tp_wait_result = 0xdead;
            SetThreadpoolWait(w, ev, &f);
            for (int j = 0; j < 200 && !tp_wait_calls; j++) Sleep(5);
            CHECK(tp_wait_calls == 1 && tp_wait_result == WAIT_TIMEOUT);
            WaitForThreadpoolWaitCallbacks(w, FALSE);
        }
    }
    CloseThreadpoolWait(w);
    CloseHandle(ev);

    /* timer-queue timers: the longest period (0xFFFFFFFE ms) fires once and then waits; the longest due time waits */
    HANDLE q = CreateTimerQueue(), a = NULL, b = NULL;
    tq_calls = 0;
    CHECK(CreateTimerQueueTimer(&a, q, tq_cb, NULL, 10, 0xFFFFFFFE, 0));
    CHECK(CreateTimerQueueTimer(&b, q, tq_cb, NULL, 0xFFFFFFFE, 0, 0));
    for (int j = 0; j < 100 && !tq_calls; j++) Sleep(10);
    Sleep(150);
    CHECK(tq_calls == 1);
    CHECK(DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE));
}

/* Windows: an absolute due time follows a wall-clock set (the timer fires when the new clock reaches it), a relative
 * one does not (audit2 9.13; 9.12: setting the clock back stalled the threadpool's relative timers). A real clock
 * set needs CAP_SYS_TIME: Titania's test hook skews the clock its timers read and runs the clock-set handlers, the
 * path a real set (timerfd ECANCELED) takes. Without the hook (Windows) there is nothing to test. */
static void test_timer_clock_set(void)
{
    LONGLONG (WINAPI *step)(LONGLONG) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestClockStep");
    if (!step || step(0) != 0) { CHECK(!test_hooks_on()); printf("note: no clock test hook, clock-set tests skipped\n"); return; }
    HANDLE ta = CreateWaitableTimerW(NULL, TRUE, NULL), tr = CreateWaitableTimerW(NULL, TRUE, NULL);
    /* forward 400 ms: the absolute one (now + 600 ms) fires ~200 ms in, the relative one (600 ms) still at 600 ms */
    LARGE_INTEGER da, dr; da.QuadPart = ft_now() + 6000000; dr.QuadPart = -6000000;
    DWORD t0 = GetTickCount();
    CHECK(SetWaitableTimer(ta, &da, 0, NULL, NULL, FALSE) && SetWaitableTimer(tr, &dr, 0, NULL, NULL, FALSE));
    CHECK(step(4000000) == 4000000);
    CHECK(WaitForSingleObject(ta, 2000) == WAIT_OBJECT_0);
    DWORD dt = GetTickCount() - t0;
    if (dt >= 450) { printf("FAIL: the absolute timer fired after %lu ms, not ~200 (clock set forward by 400 ms)\n", dt); fails++; }
    CHECK(WaitForSingleObject(tr, 2000) == WAIT_OBJECT_0);
    dt = GetTickCount() - t0;
    CHECK(dt >= 550 && dt < 1500);
    CHECK(step(-4000000) == 0);
    /* back 1 s: the absolute one (now + 300 ms) does not fire within 600 ms; forward again: at once */
    da.QuadPart = ft_now() + 3000000;
    CHECK(SetWaitableTimer(ta, &da, 0, NULL, NULL, FALSE));
    CHECK(step(-10000000) == -10000000);
    CHECK(WaitForSingleObject(ta, 600) == WAIT_TIMEOUT);
    CHECK(step(10000000) == 0);
    CHECK(WaitForSingleObject(ta, 300) == WAIT_OBJECT_0);
    /* Windows re-inserts a periodic timer with a relative interval: only its first expiry follows a set. An absolute
     * one (now + 100 ms, every 100 ms), back 1 s after its first expiry: the next comes ~100 ms later all the same
     * (bug: it kept an absolute phase, so it stopped for the second) */
    da.QuadPart = ft_now() + 1000000;
    HANDLE tp = CreateWaitableTimerW(NULL, FALSE, NULL);
    CHECK(SetWaitableTimer(tp, &da, 100, NULL, NULL, FALSE));
    CHECK(WaitForSingleObject(tp, 1000) == WAIT_OBJECT_0);
    CHECK(step(-10000000) == -10000000);
    CHECK(WaitForSingleObject(tp, 400) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(tp, 400) == WAIT_OBJECT_0);
    CHECK(step(10000000) == 0);
    /* due 0 ("now, then every 16 ms"), back 1 h: it keeps firing every ~16 ms (bug: 0 counted as absolute, the
     * timer stalled for the hour) */
    LARGE_INTEGER d0; d0.QuadPart = 0;
    CHECK(SetWaitableTimer(tp, &d0, 16, NULL, NULL, FALSE));
    CHECK(WaitForSingleObject(tp, 200) == WAIT_OBJECT_0);
    CHECK(step(-36000000000LL) == -36000000000LL);
    t0 = GetTickCount();
    int got = 0;
    for (int j = 0; j < 5; j++) got += WaitForSingleObject(tp, 200) == WAIT_OBJECT_0;
    dt = GetTickCount() - t0;
    if (got != 5 || dt > 400) { printf("FAIL: a due-0 16 ms timer fired %d/5 times in %lu ms after a 1 h clock step back\n", got, dt); fails++; }
    CHECK(step(36000000000LL) == 0);
    /* an absolute due time in the past (1 s ago) is due now and has nothing to follow: it fires at once, and its
     * period (100 ms) is not pulled in by a step forward of 1 h */
    da.QuadPart = ft_now() - 10000000;
    t0 = GetTickCount();
    CHECK(SetWaitableTimer(tp, &da, 100, NULL, NULL, FALSE));
    CHECK(WaitForSingleObject(tp, 100) == WAIT_OBJECT_0);
    CHECK(GetTickCount() - t0 < 50);
    CHECK(step(36000000000LL) == 36000000000LL);
    CHECK(WaitForSingleObject(tp, 30) == WAIT_TIMEOUT);   /* not due again before its period */
    CHECK(WaitForSingleObject(tp, 300) == WAIT_OBJECT_0);
    CHECK(step(-36000000000LL) == 0);
    /* the earliest absolute FILETIME (1): due now */
    da.QuadPart = 1;
    CHECK(SetWaitableTimer(tp, &da, 0, NULL, NULL, FALSE));
    CHECK(WaitForSingleObject(tp, 100) == WAIT_OBJECT_0);
    CancelWaitableTimer(tp);
    CloseHandle(tp);

    /* threadpool: absolute follows (+400 ms), relative does not (-1 s: a 100 ms timer still fires at ~100 ms) */
    PTP_TIMER pa = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    FILETIME f; LONGLONG v = ft_now() + 6000000; f.dwLowDateTime = (DWORD)v; f.dwHighDateTime = (DWORD)((ULONGLONG)v >> 32);
    tp_timer_calls = 0;
    t0 = GetTickCount();
    SetThreadpoolTimer(pa, &f, 0, 0);
    CHECK(step(4000000) == 4000000);
    for (int j = 0; j < 300 && !tp_timer_calls; j++) Sleep(5);
    dt = tp_timer_tick - t0;
    CHECK(tp_timer_calls == 1);
    if (tp_timer_calls != 1 || dt >= 450) { printf("FAIL: the absolute threadpool timer ran after %lu ms, not ~200\n", dt); fails++; }
    CHECK(step(-4000000) == 0);
    WaitForThreadpoolTimerCallbacks(pa, FALSE);
    v = -1000000; f.dwLowDateTime = (DWORD)v; f.dwHighDateTime = (DWORD)((ULONGLONG)v >> 32);
    tp_timer_calls = 0;
    t0 = GetTickCount();
    SetThreadpoolTimer(pa, &f, 0, 0);
    CHECK(step(-10000000) == -10000000);
    for (int j = 0; j < 300 && !tp_timer_calls; j++) Sleep(5);
    dt = tp_timer_tick - t0;
    CHECK(tp_timer_calls == 1 && dt < 500);
    CHECK(step(10000000) == 0);
    WaitForThreadpoolTimerCallbacks(pa, FALSE);
    /* periodic: due 0 every 16 ms and an absolute one (now + 50 ms, every 50 ms), both stepped back 1 h after
     * their first expiry, keep running (only the first expiry follows a set) */
    for (int k = 0; k < 2; k++) {
        v = k ? ft_now() + 500000 : 0; f.dwLowDateTime = (DWORD)v; f.dwHighDateTime = (DWORD)((ULONGLONG)v >> 32);
        DWORD per = k ? 50 : 16;
        tp_timer_calls = 0;
        SetThreadpoolTimer(pa, &f, per, 0);
        for (int j = 0; j < 100 && !tp_timer_calls; j++) Sleep(5);
        CHECK(tp_timer_calls >= 1);
        CHECK(step(-36000000000LL) == -36000000000LL);
        LONG c0 = tp_timer_calls;
        Sleep(per * 6);
        LONG c = tp_timer_calls - c0;
        if (c < 3) { printf("FAIL: periodic threadpool timer %d ran %ld times in %lu ms after a 1 h clock step back\n", k, c, per * 6); fails++; }
        CHECK(step(36000000000LL) == 0);
        SetThreadpoolTimer(pa, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(pa, TRUE);
    }
    /* a past absolute one runs at once */
    v = ft_now() - 10000000; f.dwLowDateTime = (DWORD)v; f.dwHighDateTime = (DWORD)((ULONGLONG)v >> 32);
    tp_timer_calls = 0;
    t0 = GetTickCount();
    SetThreadpoolTimer(pa, &f, 0, 0);
    for (int j = 0; j < 100 && !tp_timer_calls; j++) Sleep(2);
    CHECK(tp_timer_calls == 1 && tp_timer_tick - t0 < 100);
    WaitForThreadpoolTimerCallbacks(pa, FALSE);
    CloseThreadpoolTimer(pa);
    CloseHandle(ta); CloseHandle(tr);
}

/* ------------------------------------------------------------------ condition variables, WaitOnAddress */

static SRWLOCK cv_srw = SRWLOCK_INIT; static CRITICAL_SECTION cv_cs; static CONDITION_VARIABLE cv_a = CONDITION_VARIABLE_INIT;
static volatile LONG cv_flag;
static DWORD WINAPI cv_setter(void *p)
{
    Sleep((DWORD)(ULONG_PTR)p);
    AcquireSRWLockExclusive(&cv_srw); cv_flag = 1; ReleaseSRWLockExclusive(&cv_srw);
    WakeConditionVariable(&cv_a);
    return 0;
}
static volatile LONG addr_word;
static DWORD WINAPI addr_setter(void *p) { Sleep((DWORD)(ULONG_PTR)p); InterlockedExchange(&addr_word, 1); WakeByAddressSingle((void *)&addr_word); return 0; }

static void test_condvars(void)
{
    InitializeCriticalSection(&cv_cs);
    /* timeouts: FALSE with ERROR_TIMEOUT, the lock held again */
    AcquireSRWLockExclusive(&cv_srw);
    SetLastError(0xdeadbeef); CHECK(!SleepConditionVariableSRW(&cv_a, &cv_srw, 0, 0) && GetLastError() == ERROR_TIMEOUT);
    SetLastError(0xdeadbeef); CHECK(!SleepConditionVariableSRW(&cv_a, &cv_srw, 30, 0) && GetLastError() == ERROR_TIMEOUT);
    CHECK(!TryAcquireSRWLockShared(&cv_srw));   /* still owned exclusively */
    ReleaseSRWLockExclusive(&cv_srw);
    EnterCriticalSection(&cv_cs); EnterCriticalSection(&cv_cs);
    SetLastError(0xdeadbeef); CHECK(!SleepConditionVariableCS(&cv_a, &cv_cs, 20) && GetLastError() == ERROR_TIMEOUT);
    CHECK(cv_cs.RecursionCount == 2);           /* the recursion survives the wait */
    LeaveCriticalSection(&cv_cs); LeaveCriticalSection(&cv_cs);
    AcquireSRWLockShared(&cv_srw);
    SetLastError(0xdeadbeef); CHECK(!SleepConditionVariableSRW(&cv_a, &cv_srw, 10, CONDITION_VARIABLE_LOCKMODE_SHARED) && GetLastError() == ERROR_TIMEOUT);
    ReleaseSRWLockShared(&cv_srw);
    /* a wake from another thread, after the waiter is asleep (beyond the spin) and while it spins */
    for (int delay = 0; delay <= 100; delay += 100) {
        cv_flag = 0;
        HANDLE t = thread(cv_setter, (void *)(ULONG_PTR)delay);
        AcquireSRWLockExclusive(&cv_srw);
        BOOL ok = TRUE;
        while (!cv_flag && ok) ok = SleepConditionVariableSRW(&cv_a, &cv_srw, 5000, 0);
        ReleaseSRWLockExclusive(&cv_srw);
        CHECK(ok && cv_flag);
        join(t);
    }
    /* WaitOnAddress: NULL pointers, bad size, a value that already differs, timeout, a wake */
    LONG cmp = 0; addr_word = 0;
    SetLastError(0xdeadbeef); CHECK(!WaitOnAddress(NULL, &cmp, 4, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!WaitOnAddress(&addr_word, NULL, 4, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!WaitOnAddress(&addr_word, &cmp, 3, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!WaitOnAddress(&addr_word, &cmp, 16, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    LONG other = 5;
    CHECK(WaitOnAddress(&addr_word, &other, sizeof other, INFINITE));   /* differs: returns at once */
    BYTE b0 = 0; CHECK(WaitOnAddress(&addr_word, &b0, 1, 0) == FALSE && GetLastError() == ERROR_TIMEOUT);
    SetLastError(0xdeadbeef); CHECK(!WaitOnAddress(&addr_word, &cmp, sizeof cmp, 20) && GetLastError() == ERROR_TIMEOUT);
    for (int delay = 0; delay <= 100; delay += 100) {
        addr_word = 0;
        HANDLE t = thread(addr_setter, (void *)(ULONG_PTR)delay);
        BOOL ok = TRUE;
        while (addr_word == 0 && ok) ok = WaitOnAddress(&addr_word, &cmp, sizeof cmp, 5000);
        CHECK(ok && addr_word == 1);
        join(t);
    }
    /* RtlWaitOnAddress: an NT timeout and an NTSTATUS. Bug: it was kernel32's WaitOnAddress under another name
     * (the timeout pointer read as milliseconds; TRUE/FALSE returned: a timeout looked like STATUS_WAIT_0).
     * Values as in Wine's ntdll/tests/sync.c test_wait_on_address. */
    NTSTATUS (WINAPI *pRtlWaitOnAddress)(const volatile void *, const void *, SIZE_T, const LARGE_INTEGER *) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlWaitOnAddress");
    CHECK(pRtlWaitOnAddress != NULL);
    if (pRtlWaitOnAddress) {
        LARGE_INTEGER tmo; LONG64 word64 = 0, cmp64 = 0;
        addr_word = 0; cmp = 0;
        SetLastError(0xdeadbeef);
        CHECK(pRtlWaitOnAddress(NULL, &cmp, 4, NULL) == (NTSTATUS)0xC000000D);
        CHECK(pRtlWaitOnAddress(&addr_word, NULL, 4, NULL) == (NTSTATUS)0xC000000D);
        CHECK(pRtlWaitOnAddress(&addr_word, &cmp, 5, NULL) == (NTSTATUS)0xC000000D);   /* STATUS_INVALID_PARAMETER, also without a timeout */
        CHECK(pRtlWaitOnAddress(&addr_word, &cmp, 0, NULL) == (NTSTATUS)0xC000000D);
        tmo.QuadPart = 0;
        CHECK(pRtlWaitOnAddress(&addr_word, &cmp, 3, &tmo) == (NTSTATUS)0xC000000D);
        CHECK(pRtlWaitOnAddress(&addr_word, &cmp, sizeof cmp, &tmo) == STATUS_TIMEOUT);   /* zero: only the comparison */
        tmo.QuadPart = -200000;                                                            /* 20 ms, relative */
        DWORD t0 = GetTickCount();
        CHECK(pRtlWaitOnAddress(&addr_word, &cmp, sizeof cmp, &tmo) == STATUS_TIMEOUT);
        DWORD dt = GetTickCount() - t0;
        CHECK(dt >= 15 && dt < 2000);
        CHECK(pRtlWaitOnAddress(&word64, &cmp64, 8, &tmo) == STATUS_TIMEOUT);
        FILETIME ft; GetSystemTimeAsFileTime(&ft);                                         /* absolute: 30 ms from now, and one in the past */
        tmo.QuadPart = (((LONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime) + 300000;
        t0 = GetTickCount();
        CHECK(pRtlWaitOnAddress(&addr_word, &cmp, sizeof cmp, &tmo) == STATUS_TIMEOUT);
        dt = GetTickCount() - t0;
        CHECK(dt >= 15 && dt < 2000);
        tmo.QuadPart = 1;
        CHECK(pRtlWaitOnAddress(&addr_word, &cmp, sizeof cmp, &tmo) == STATUS_TIMEOUT);
        other = 5; tmo.QuadPart = -200000;
        CHECK(pRtlWaitOnAddress(&addr_word, &other, sizeof other, NULL) == STATUS_WAIT_0);   /* differs: at once */
        CHECK(pRtlWaitOnAddress(&addr_word, &other, sizeof other, &tmo) == STATUS_WAIT_0);
        cmp64 = 1; CHECK(pRtlWaitOnAddress(&word64, &cmp64, 8, NULL) == STATUS_WAIT_0);
        cmp64 = 0x100; CHECK(pRtlWaitOnAddress(&word64, &cmp64, 1, &tmo) == STATUS_TIMEOUT); /* size 1 compares the low byte only */
        CHECK(GetLastError() == 0xdeadbeef);                                               /* no last error from ntdll */
        /* bug (i386): a timeout longer than a 32-bit time_t holds ("forever": INT64_MIN and its neighbours, a
         * far-future absolute time) wrapped and returned at once, so the caller's wait loop spun a core */
        static const LONGLONG forever[] = { (LONGLONG)0x8000000000000000ull, -0x7FFFFFFFFFFFFFFFll, 0x7FFFFFFFFFFFFFFFll, -(LONGLONG)0x100000000ll * 10000000 };
        for (unsigned k = 0; k < sizeof forever / sizeof forever[0]; k++) {
            addr_word = 0; tmo.QuadPart = forever[k];
            HANDLE t = thread(addr_setter, (void *)(ULONG_PTR)150);
            NTSTATUS st = STATUS_WAIT_0; int calls = 0;
            while (addr_word == 0 && st == STATUS_WAIT_0 && calls < 1000000) { st = pRtlWaitOnAddress(&addr_word, &cmp, sizeof cmp, &tmo); calls++; }
            CHECK(st == STATUS_WAIT_0 && addr_word == 1 && calls < 100);   /* it blocked until the wake (a few spurious returns are allowed) */
            join(t);
        }
        for (int delay = 0; delay <= 100; delay += 100) {                                  /* a wake, without a timeout */
            addr_word = 0;
            HANDLE t = thread(addr_setter, (void *)(ULONG_PTR)delay);
            NTSTATUS st = STATUS_WAIT_0;
            while (addr_word == 0 && st == STATUS_WAIT_0) st = pRtlWaitOnAddress(&addr_word, &cmp, sizeof cmp, NULL);
            CHECK(st == STATUS_WAIT_0 && addr_word == 1);
            join(t);
        }
    }
    DeleteCriticalSection(&cv_cs);
}

/* condition-variable and WaitOnAddress ping-pong: a wake that skips the futex syscall because
 * nobody was counted asleep must never be lost (the sleeper-count protocol) */
#define CVP_ROUNDS 100000
static SRWLOCK cvp_lock = SRWLOCK_INIT; static CONDITION_VARIABLE cvp_cv = CONDITION_VARIABLE_INIT; static volatile LONG cvp_turn;
static DWORD WINAPI cvp_partner(void *p)
{
    (void)p;
    AcquireSRWLockExclusive(&cvp_lock);
    for (int i = 0; i < CVP_ROUNDS; i++) {
        while (cvp_turn != 1) if (!SleepConditionVariableSRW(&cvp_cv, &cvp_lock, 10000, 0)) { ReleaseSRWLockExclusive(&cvp_lock); return 1; }
        cvp_turn = 0; WakeAllConditionVariable(&cvp_cv);
    }
    ReleaseSRWLockExclusive(&cvp_lock);
    return 0;
}
static volatile LONG wap_word;
static DWORD WINAPI wap_partner(void *p)
{
    (void)p;
    for (int i = 0; i < CVP_ROUNDS; i++) {
        LONG one = 1;
        while (wap_word != 0) if (!WaitOnAddress(&wap_word, &one, sizeof one, 10000)) return 1;
        InterlockedExchange(&wap_word, 1); WakeByAddressSingle((void *)&wap_word);
    }
    return 0;
}
static void stress_condvars(void)
{
    cvp_turn = 0;
    HANDLE t = thread(cvp_partner, NULL);
    int bad = 0;
    AcquireSRWLockExclusive(&cvp_lock);
    for (int i = 0; i < CVP_ROUNDS && !bad; i++) {
        cvp_turn = 1; WakeAllConditionVariable(&cvp_cv);
        while (cvp_turn != 0) if (!SleepConditionVariableSRW(&cvp_cv, &cvp_lock, 10000, 0)) { bad = 1; break; }
    }
    ReleaseSRWLockExclusive(&cvp_lock);
    DWORD c = 9; WaitForSingleObject(t, 30000); GetExitCodeThread(t, &c); CloseHandle(t);
    CHECK(!bad && c == 0);
    wap_word = 1;
    t = thread(wap_partner, NULL);
    bad = 0;
    for (int i = 0; i < CVP_ROUNDS && !bad; i++) {
        LONG zero = 0;
        InterlockedExchange(&wap_word, 0); WakeByAddressSingle((void *)&wap_word);
        while (wap_word == 0) if (!WaitOnAddress(&wap_word, &zero, sizeof zero, 10000)) { bad = 1; break; }
    }
    c = 9; WaitForSingleObject(t, 30000); GetExitCodeThread(t, &c); CloseHandle(t);
    CHECK(!bad && c == 0);
}

/* ------------------------------------------------------------------ stress */

/* Wait-all atomicity under concurrent signals: producers release two semaphores, wait-all
 * consumers take pairs, stealers take single units of the first one. A wait-all that consumed
 * part of its objects without completing would lose units. */
#define WA_UNITS 20000
static HANDLE wa_s[2]; static volatile LONG wa_pairs, wa_stolen, wa_stop;
static DWORD WINAPI wa_producer(void *p) { (void)p; for (int i = 0; i < WA_UNITS; i++) { ReleaseSemaphore(wa_s[0], 1, NULL); ReleaseSemaphore(wa_s[1], 1, NULL); } return 0; }
static DWORD WINAPI wa_consumer(void *p)
{
    (void)p;
    while (!wa_stop) {
        DWORD r = WaitForMultipleObjects(2, wa_s, TRUE, 20);
        if (r == WAIT_OBJECT_0) InterlockedIncrement(&wa_pairs);
        else if (r != WAIT_TIMEOUT) return 1;
    }
    return 0;
}
static DWORD WINAPI wa_stealer(void *p)
{
    (void)p;
    while (!wa_stop) {
        DWORD r = WaitForSingleObject(wa_s[0], 1);
        if (r == WAIT_OBJECT_0) { InterlockedIncrement(&wa_stolen); Sleep(0); }
    }
    return 0;
}
static LONG drain(HANDLE s) { LONG n = 0; while (WaitForSingleObject(s, 0) == WAIT_OBJECT_0) n++; return n; }
static void stress_wait_all(void)
{
    wa_s[0] = CreateSemaphoreW(NULL, 0, 0x7FFFFFFF, NULL); wa_s[1] = CreateSemaphoreW(NULL, 0, 0x7FFFFFFF, NULL);
    wa_pairs = wa_stolen = wa_stop = 0;
    HANDLE t[6];
    for (int i = 0; i < 3; i++) t[i] = thread(wa_consumer, NULL);
    t[3] = thread(wa_stealer, NULL);
    t[4] = thread(wa_producer, NULL); t[5] = thread(wa_producer, NULL);
    WaitForMultipleObjects(2, &t[4], TRUE, INFINITE);
    Sleep(100);
    wa_stop = 1;
    DWORD codes = 0;
    for (int i = 0; i < 4; i++) { DWORD c; WaitForSingleObject(t[i], 20000); GetExitCodeThread(t[i], &c); codes |= c; }
    for (int i = 0; i < 6; i++) CloseHandle(t[i]);
    LONG left0 = drain(wa_s[0]), left1 = drain(wa_s[1]);
    CHECK(codes == 0);
    CHECK(wa_pairs + wa_stolen + left0 == 2 * WA_UNITS);
    CHECK(wa_pairs + left1 == 2 * WA_UNITS);
    if (wa_pairs + wa_stolen + left0 != 2 * WA_UNITS || wa_pairs + left1 != 2 * WA_UNITS)
        printf("  wait-all: pairs %ld stolen %ld left %ld/%ld\n", wa_pairs, wa_stolen, left0, left1);
    CloseHandle(wa_s[0]); CloseHandle(wa_s[1]);
}

/* Handoff exactness: units of one semaphore and signals of one auto-reset event are neither lost
 * nor duplicated with many waiters and releasers; wait-any over 64 shared semaphores too. */
#define HX_ROUNDS 20000
static HANDLE hx_sems[64]; static volatile LONG hx_taken;
static DWORD WINAPI hx_worker(void *p)
{
    unsigned s = (unsigned)(ULONG_PTR)p * 2654435761u + 7;
    for (int i = 0; i < HX_ROUNDS; i++) {
        s = s * 1103515245u + 12345u;
        ReleaseSemaphore(hx_sems[(s >> 16) & 63], 1, NULL);
        DWORD r = WaitForMultipleObjects(64, hx_sems, FALSE, 10000);
        if (r >= WAIT_OBJECT_0 + 64) return 1;
        InterlockedIncrement(&hx_taken);
    }
    return 0;
}
static HANDLE ev_auto; static volatile LONG ev_got, ev_set_done;
static DWORD WINAPI ev_waiter(void *p)
{
    (void)p;
    for (;;) {
        DWORD r = WaitForSingleObject(ev_auto, 20);
        if (r == WAIT_OBJECT_0) InterlockedIncrement(&ev_got);
        else if (ev_set_done) return 0;
    }
}
static void stress_handoff(void)
{
    for (int i = 0; i < 64; i++) hx_sems[i] = CreateSemaphoreW(NULL, 0, 0x7FFFFFFF, NULL);
    hx_taken = 0;
    HANDLE t[4]; DWORD codes = 0;
    for (int i = 0; i < 4; i++) t[i] = thread(hx_worker, (void *)(ULONG_PTR)i);
    for (int i = 0; i < 4; i++) { DWORD c; WaitForSingleObject(t[i], 60000); GetExitCodeThread(t[i], &c); codes |= c; CloseHandle(t[i]); }
    LONG left = 0; for (int i = 0; i < 64; i++) { left += drain(hx_sems[i]); CloseHandle(hx_sems[i]); }
    CHECK(codes == 0 && hx_taken == 4 * HX_ROUNDS && left == 0);

    /* auto-reset event: every successful wait is matched by a SetEvent that found it unsignaled;
     * a set handed to a sleeping waiter must not leave the event signaled as well */
    ev_auto = CreateEventW(NULL, FALSE, FALSE, NULL); ev_got = 0; ev_set_done = 0;
    for (int i = 0; i < 3; i++) t[i] = thread(ev_waiter, NULL);
    LONG sets = 0;
    for (int i = 0; i < 20000; i++) {
        /* only set when every earlier set was consumed: then each SetEvent is exactly one wake */
        while (ev_got != sets) YieldProcessor();
        SetEvent(ev_auto); sets++;
    }
    while (ev_got != sets) Sleep(0);
    ev_set_done = 1;
    for (int i = 0; i < 3; i++) join(t[i]);
    CHECK(ev_got == sets && WaitForSingleObject(ev_auto, 0) == WAIT_TIMEOUT);
    CloseHandle(ev_auto);
}

/* Mutex abandonment under contention: threads take the mutex, check mutual exclusion and
 * sometimes exit while holding it. Every abandonment is reported exactly once, to the next
 * owner. */
static HANDLE ab_mtx; static volatile LONG ab_inside, ab_overlap, ab_abandoned_seen, ab_abandoned_done, ab_rounds;
static DWORD WINAPI ab_worker(void *p)
{
    unsigned s = (unsigned)(ULONG_PTR)p * 2246822519u + 3;
    for (;;) {
        DWORD r = WaitForSingleObject(ab_mtx, 10000);
        if (r != WAIT_OBJECT_0 && r != WAIT_ABANDONED_0) return 1;
        if (InterlockedIncrement(&ab_inside) != 1) InterlockedIncrement(&ab_overlap);
        if (r == WAIT_ABANDONED_0) InterlockedIncrement(&ab_abandoned_seen);
        LONG n = InterlockedIncrement(&ab_rounds);
        s = s * 1103515245u + 12345u;
        InterlockedDecrement(&ab_inside);
        if (n > 4000) { ReleaseMutex(ab_mtx); return 0; }
        if (((s >> 16) & 31) == 0) { InterlockedIncrement(&ab_abandoned_done); return 0; }   /* exit owning it */
        ReleaseMutex(ab_mtx);
    }
}
static void stress_abandon(void)
{
    ab_mtx = CreateMutexW(NULL, FALSE, NULL);
    ab_inside = ab_overlap = ab_abandoned_seen = ab_abandoned_done = ab_rounds = 0;
    HANDLE t[64]; int n = 0, live = 0; DWORD codes = 0;
    for (int i = 0; i < 4; i++) t[n++] = thread(ab_worker, (void *)(ULONG_PTR)i), live++;
    /* keep four workers running: replace those that exit */
    while (ab_rounds <= 4000 && n < 64) {
        DWORD r = WaitForMultipleObjects((DWORD)n, t, FALSE, 50);
        if (r < WAIT_OBJECT_0 + (DWORD)n) {
            DWORD c; GetExitCodeThread(t[r], &c); codes |= c; CloseHandle(t[r]); t[r] = t[--n];
            if (ab_rounds <= 4000) t[n++] = thread(ab_worker, (void *)(ULONG_PTR)(n + 100 + ab_rounds));
        }
    }
    for (int i = 0; i < n; i++) { DWORD c; WaitForSingleObject(t[i], 20000); GetExitCodeThread(t[i], &c); codes |= c; CloseHandle(t[i]); }
    DWORD r = WaitForSingleObject(ab_mtx, 0);
    if (r == WAIT_ABANDONED_0) ab_abandoned_seen++;
    CHECK(r == WAIT_OBJECT_0 || r == WAIT_ABANDONED_0);
    CHECK(codes == 0 && ab_overlap == 0);
    CHECK(ab_abandoned_seen == ab_abandoned_done);
    if (ab_abandoned_seen != ab_abandoned_done) printf("  abandoned: seen %ld done %ld\n", ab_abandoned_seen, ab_abandoned_done);
    CloseHandle(ab_mtx);
}

/* SignalObjectAndWait ping-pong between two threads on two auto-reset events: each signal must
 * reach the partner already queued on its event (no lost wakeups, no deadlock) */
static HANDLE sw_a, sw_b;
static DWORD WINAPI sw_partner(void *p)
{
    int n = (int)(ULONG_PTR)p;
    WaitForSingleObject(sw_a, INFINITE);
    for (int i = 0; i < n; i++) if (SignalObjectAndWait(sw_b, sw_a, 10000, FALSE) != WAIT_OBJECT_0) return 1;
    SetEvent(sw_b);
    return 0;
}
static void stress_signal_and_wait(void)
{
    sw_a = CreateEventW(NULL, FALSE, FALSE, NULL); sw_b = CreateEventW(NULL, FALSE, FALSE, NULL);
    const int N = 20000;
    HANDLE t = thread(sw_partner, (void *)(ULONG_PTR)N);
    int bad = 0;
    for (int i = 0; i < N + 1; i++) if (SignalObjectAndWait(sw_a, sw_b, 10000, FALSE) != WAIT_OBJECT_0) { bad++; break; }
    DWORD c = 9; WaitForSingleObject(t, 20000); GetExitCodeThread(t, &c); CloseHandle(t);
    CHECK(bad == 0 && c == 0);
    CloseHandle(sw_a); CloseHandle(sw_b);
}

/* Threads exit while many threads wait for all of them (thread objects signal from exit). */
static DWORD WINAPI wait_all_threads(void *p) { HANDLE *ts = p; return WaitForMultipleObjects(16, ts, TRUE, 20000); }
static DWORD WINAPI short_sleep(void *p) { Sleep((DWORD)(ULONG_PTR)p); return 0; }
static void stress_thread_objects(void)
{
    HANDLE ts[16], ws[4];
    for (int i = 0; i < 16; i++) ts[i] = thread(short_sleep, (void *)(ULONG_PTR)(i * 7 % 50));
    for (int i = 0; i < 4; i++) ws[i] = thread(wait_all_threads, ts);
    DWORD codes = 0;
    for (int i = 0; i < 4; i++) { DWORD c; WaitForSingleObject(ws[i], 30000); GetExitCodeThread(ws[i], &c); codes |= c; CloseHandle(ws[i]); }
    CHECK(codes == WAIT_OBJECT_0);
    for (int i = 0; i < 16; i++) CloseHandle(ts[i]);
}

/* ------------------------------------------------------------------ InitOnce (Wine's kernel32/tests/sync.c values) */

static volatile LONG io_calls;
static BOOL WINAPI io_cb(INIT_ONCE *once, void *param, void **ctx) { (void)once; InterlockedIncrement(&io_calls); *ctx = param; return TRUE; }
static BOOL WINAPI io_fail_cb(INIT_ONCE *once, void *param, void **ctx) { (void)once; (void)param; (void)ctx; return FALSE; }

static void test_init_once(void)
{
    INIT_ONCE once; BOOL pending; void *ctx;
    /* InitOnceExecuteOnce: the callback runs once, the context comes back */
    InitOnceInitialize(&once); io_calls = 0; ctx = NULL;
    CHECK(InitOnceExecuteOnce(&once, io_cb, (void *)0xdeadbee0, &ctx) && ctx == (void *)0xdeadbee0 && io_calls == 1);
    ctx = NULL;
    CHECK(InitOnceExecuteOnce(&once, io_cb, (void *)0x1230, &ctx) && ctx == (void *)0xdeadbee0 && io_calls == 1);
    CHECK(once.Ptr == (void *)0xdeadbee2);
    /* a failing callback leaves the once uninitialised */
    InitOnceInitialize(&once);
    CHECK(!InitOnceExecuteOnce(&once, io_fail_cb, NULL, &ctx) && once.Ptr == NULL);

    /* bug: INIT_ONCE_CHECK_ONLY (1) was taken for INIT_ONCE_ASYNC (2), so a check-only call on a
     * fresh once began the initialisation (and the next real begin blocked for good) */
    InitOnceInitialize(&once);
    pending = 0xf; SetLastError(0xdeadbeef);
    CHECK(!InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY, &pending, &ctx) && GetLastError() == ERROR_GEN_FAILURE);
    CHECK(pending == 0xf && once.Ptr == NULL);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY | INIT_ONCE_ASYNC, &pending, &ctx) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* synchronous begin, check-only while in progress, completion */
    CHECK(InitOnceBeginInitialize(&once, 0, &pending, &ctx) && pending && once.Ptr == (void *)1);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY, &pending, &ctx) && GetLastError() == ERROR_GEN_FAILURE);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceBeginInitialize(&once, INIT_ONCE_ASYNC, &pending, &ctx) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceComplete(&once, INIT_ONCE_INIT_FAILED, (void *)0xdeadbee0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceComplete(&once, INIT_ONCE_INIT_FAILED | INIT_ONCE_ASYNC, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceComplete(&once, 0, (void *)0xdeadbeef) && GetLastError() == ERROR_INVALID_PARAMETER);   /* low bits set */
    CHECK(once.Ptr == (void *)1);
    CHECK(InitOnceComplete(&once, 0, (void *)0xdeadbee0) && once.Ptr == (void *)0xdeadbee2);
    ctx = NULL;
    CHECK(InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY, &pending, &ctx) && !pending && ctx == (void *)0xdeadbee0);
    /* nothing in progress: ERROR_GEN_FAILURE */
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceComplete(&once, 0, NULL) && GetLastError() == ERROR_GEN_FAILURE);
    InitOnceInitialize(&once);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceComplete(&once, INIT_ONCE_INIT_FAILED, NULL) && GetLastError() == ERROR_GEN_FAILURE && once.Ptr == NULL);
    /* a failed synchronous initialisation goes back to the start */
    CHECK(InitOnceBeginInitialize(&once, 0, &pending, &ctx) && pending);
    CHECK(InitOnceComplete(&once, INIT_ONCE_INIT_FAILED, NULL) && once.Ptr == NULL);

    /* asynchronous: several callers may begin, the first completion wins */
    InitOnceInitialize(&once);
    CHECK(InitOnceBeginInitialize(&once, INIT_ONCE_ASYNC, &pending, &ctx) && pending && once.Ptr == (void *)3);
    CHECK(InitOnceBeginInitialize(&once, INIT_ONCE_ASYNC, &pending, &ctx) && pending && once.Ptr == (void *)3);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceBeginInitialize(&once, 0, &pending, &ctx) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY, &pending, &ctx) && GetLastError() == ERROR_GEN_FAILURE);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceComplete(&once, INIT_ONCE_INIT_FAILED, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceComplete(&once, 0, (void *)0xdeadbee0) && GetLastError() == ERROR_INVALID_PARAMETER);   /* not async */
    CHECK(once.Ptr == (void *)3);
    CHECK(InitOnceComplete(&once, INIT_ONCE_ASYNC, (void *)0xdeadbee0) && once.Ptr == (void *)0xdeadbee2);
    SetLastError(0xdeadbeef);
    CHECK(!InitOnceComplete(&once, INIT_ONCE_ASYNC, (void *)0x5550) && GetLastError() == ERROR_GEN_FAILURE);   /* the loser */
    CHECK(InitOnceBeginInitialize(&once, INIT_ONCE_CHECK_ONLY, &pending, &ctx) && !pending && ctx == (void *)0xdeadbee0);
}

/* ------------------------------------------------------------------ ntdll names and NTSTATUS forms (src/rtl_sync.cpp) */

typedef LONG NTSTATUS_;
static void *nt(const char *n) { void *p = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), n); if (!p) { printf("FAIL missing ntdll!%s\n", n); fails++; } return p; }
typedef struct { CRITICAL_SECTION cs; HANDLE shared_sem; UINT shared_waiters; HANDLE excl_sem; UINT excl_waiters; INT active; HANDLE owner; DWORD boost; void *debug; } RWL;
static RWL rwl; static volatile LONG rwl_inside, rwl_writer_seen;
static BOOLEAN (WINAPI *pAcqShared)(RWL *, BOOLEAN); static BOOLEAN (WINAPI *pAcqExcl)(RWL *, BOOLEAN); static void (WINAPI *pRelRes)(RWL *);
static DWORD WINAPI rwl_reader(void *p)
{
    (void)p;
    for (int i = 0; i < 200; i++) {
        pAcqShared(&rwl, TRUE);
        InterlockedIncrement(&rwl_inside);
        if (rwl_writer_seen) { fails++; printf("FAIL reader inside with a writer\n"); }
        InterlockedDecrement(&rwl_inside);
        pRelRes(&rwl);
    }
    return 0;
}
static DWORD WINAPI rwl_writer(void *p)
{
    (void)p;
    for (int i = 0; i < 100; i++) {
        pAcqExcl(&rwl, TRUE);
        rwl_writer_seen = 1;
        if (rwl_inside) { fails++; printf("FAIL writer with readers inside\n"); }
        rwl_writer_seen = 0;
        pRelRes(&rwl);
    }
    return 0;
}
static SYNCHRONIZATION_BARRIER bar; static volatile LONG bar_phase_count[3], bar_last;
static DWORD WINAPI barrier_thread(void *p)
{
    (void)p;
    for (int ph = 0; ph < 3; ph++) {
        InterlockedIncrement(&bar_phase_count[ph]);
        if (EnterSynchronizationBarrier(&bar, 0)) InterlockedIncrement(&bar_last);
        if (bar_phase_count[ph] != 4) { fails++; printf("FAIL barrier phase %d left early (%ld)\n", ph, bar_phase_count[ph]); }
    }
    return 0;
}
/* DeleteTimerQueueTimer async delete race helper (audit Critical #8) */
struct dtimer_st { volatile LONG fired, freed, uaf; HANDLE done_ev; };
static void CALLBACK dtimer_cb(void *param, BOOLEAN fired)
{
    (void)fired;
    struct dtimer_st *st = (struct dtimer_st *)param;
    if (InterlockedCompareExchange(&st->freed, 0, 0)) InterlockedIncrement(&st->uaf);
    InterlockedIncrement(&st->fired);
    if (st->done_ev) SetEvent(st->done_ev);
}

static BOOL WINAPI once_fn(INIT_ONCE *o, void *param, void **ctx) { (void)o; *ctx = param; return param != NULL; }
static void test_rtl_sync(void)
{
    NTSTATUS_ (WINAPI *pBegin)(INIT_ONCE *, ULONG, void **) = nt("RtlRunOnceBeginInitialize");
    NTSTATUS_ (WINAPI *pComplete)(INIT_ONCE *, ULONG, void *) = nt("RtlRunOnceComplete");
    NTSTATUS_ (WINAPI *pExec)(INIT_ONCE *, void *, void *, void **) = nt("RtlRunOnceExecuteOnce");
    void (WINAPI *pOnceInit)(INIT_ONCE *) = nt("RtlRunOnceInitialize");
    NTSTATUS_ (WINAPI *pSleepSRW)(CONDITION_VARIABLE *, SRWLOCK *, LARGE_INTEGER *, ULONG) = nt("RtlSleepConditionVariableSRW");
    NTSTATUS_ (WINAPI *pSleepCS)(CONDITION_VARIABLE *, CRITICAL_SECTION *, LARGE_INTEGER *) = nt("RtlSleepConditionVariableCS");
    BOOLEAN (WINAPI *pTryExcl)(SRWLOCK *) = nt("RtlTryAcquireSRWLockExclusive");
    BOOLEAN (WINAPI *pTryShared)(SRWLOCK *) = nt("RtlTryAcquireSRWLockShared");
    NTSTATUS_ (WINAPI *pInitCSEx)(CRITICAL_SECTION *, ULONG, ULONG) = nt("RtlInitializeCriticalSectionEx");
    NTSTATUS_ (WINAPI *pFlsAlloc)(void *, ULONG *) = nt("RtlFlsAlloc");
    NTSTATUS_ (WINAPI *pFlsFree)(ULONG) = nt("RtlFlsFree");
    NTSTATUS_ (WINAPI *pFlsGet)(ULONG, void **) = nt("RtlFlsGetValue");
    NTSTATUS_ (WINAPI *pFlsSet)(ULONG, void *) = nt("RtlFlsSetValue");
    void (WINAPI *pInitRes)(RWL *) = nt("RtlInitializeResource");
    void (WINAPI *pDelRes)(RWL *) = nt("RtlDeleteResource");
    void (WINAPI *pS2X)(RWL *) = nt("RtlConvertSharedToExclusive");
    void (WINAPI *pX2S)(RWL *) = nt("RtlConvertExclusiveToShared");
    NTSTATUS_ (WINAPI *pInitBarrier)(SYNCHRONIZATION_BARRIER *, LONG, LONG) = nt("RtlInitBarrier");
    BOOLEAN (WINAPI *pBarrier)(SYNCHRONIZATION_BARRIER *, ULONG) = nt("RtlBarrier");
    void (WINAPI *pDelBarrier)(SYNCHRONIZATION_BARRIER *) = nt("RtlDeleteBarrier");
    BOOLEAN (WINAPI *pQpc)(LARGE_INTEGER *) = nt("RtlQueryPerformanceCounter");
    BOOLEAN (WINAPI *pQpf)(LARGE_INTEGER *) = nt("RtlQueryPerformanceFrequency");
    LONGLONG (WINAPI *pPrecise)(void) = nt("RtlGetSystemTimePrecise");
    BOOLEAN (WINAPI *pUnbiased)(ULONGLONG *) = nt("RtlQueryUnbiasedInterruptTime");
    USHORT (WINAPI *pDepth)(SLIST_HEADER *) = nt("RtlQueryDepthSList");
    SLIST_ENTRY *(WINAPI *pFirst)(SLIST_HEADER *) = nt("RtlFirstEntrySList");
    SLIST_ENTRY *(WINAPI *pPushListEx)(SLIST_HEADER *, SLIST_ENTRY *, SLIST_ENTRY *, ULONG) = nt("RtlInterlockedPushListSListEx");
    pAcqShared = nt("RtlAcquireResourceShared"); pAcqExcl = nt("RtlAcquireResourceExclusive"); pRelRes = nt("RtlReleaseResource");
    if (fails) return;

    /* run once: STATUS_PENDING asks the caller to initialise */
    INIT_ONCE once; void *ctx = NULL;
    pOnceInit(&once);
    CHECK(pBegin(&once, 1 /* CHECK_ONLY */, &ctx) == (NTSTATUS_)0xC0000001);
    CHECK(pBegin(&once, 8, &ctx) == (NTSTATUS_)0xC00000F0);
    CHECK(pBegin(&once, 0, &ctx) == 0x103);
    CHECK(pComplete(&once, 8, NULL) == (NTSTATUS_)0xC00000F0);
    CHECK(pComplete(&once, 0, (void *)0x1230) == 0);
    SetLastError(0x13572468);
    CHECK(pBegin(&once, 0, &ctx) == 0 && ctx == (void *)0x1230 && GetLastError() == 0x13572468);
    ctx = NULL;
    CHECK(pBegin(&once, 1 /* CHECK_ONLY */, &ctx) == 0 && ctx == (void *)0x1230 && GetLastError() == 0x13572468);
    ctx = NULL;
    CHECK(pBegin(&once, 2 /* ASYNC */, &ctx) == 0 && ctx == (void *)0x1230 && GetLastError() == 0x13572468);
    CHECK(pBegin(&once, 3 /* CHECK_ONLY | ASYNC */, &ctx) == (NTSTATUS_)0xC00000F0 && GetLastError() == 0x13572468);
    CHECK(pBegin(NULL, 0, &ctx) == (NTSTATUS_)0xC000000D);
    CHECK(pComplete(&once, 0, NULL) != 0);                                              /* already done */
    pOnceInit(&once); ctx = NULL;
    CHECK(pExec(&once, once_fn, (void *)0x40, &ctx) == 0 && ctx == (void *)0x40);
    pOnceInit(&once);
    CHECK(pExec(&once, once_fn, NULL, &ctx) == (NTSTATUS_)0xC0000001);                  /* the callback failed */
    CHECK(pBegin(&once, 0, &ctx) == 0x103);                                             /* and can be retried */
    pComplete(&once, 0, NULL);

    /* condition variables with NT timeouts */
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT; SRWLOCK l = SRWLOCK_INIT; CRITICAL_SECTION cs; LARGE_INTEGER to; to.QuadPart = -10 * 10000;
    AcquireSRWLockExclusive(&l);
    CHECK(pSleepSRW(&cv, &l, &to, 0) == 0x102);                                        /* STATUS_TIMEOUT, lock held again */
    CHECK(!pTryExcl(&l) && !pTryShared(&l));
    ReleaseSRWLockExclusive(&l);
    CHECK(pTryShared(&l) && pTryShared(&l) && !pTryExcl(&l));
    ReleaseSRWLockShared(&l); ReleaseSRWLockShared(&l);
    CHECK(pTryExcl(&l)); ReleaseSRWLockExclusive(&l);
    CHECK(pInitCSEx(&cs, 100, 0) == 0);
    EnterCriticalSection(&cs);
    CHECK(pSleepCS(&cv, &cs, &to) == 0x102 && cs.RecursionCount == 1);
    LeaveCriticalSection(&cs); DeleteCriticalSection(&cs);

    /* fiber local storage */
    ULONG fi = 0; void *fv = (void *)1;
    CHECK(pFlsAlloc(NULL, &fi) == 0);
    CHECK(pFlsGet(fi, &fv) == 0 && fv == NULL);
    CHECK(pFlsSet(fi, (void *)0x77) == 0 && pFlsGet(fi, &fv) == 0 && fv == (void *)0x77);
    CHECK(pFlsFree(fi) == 0);
    CHECK(pFlsFree(fi) == (NTSTATUS_)0xC000000D);                                     /* freed twice */
    CHECK(pFlsGet(0, &fv) == (NTSTATUS_)0xC000000D && pFlsSet(0, NULL) == (NTSTATUS_)0xC000000D && pFlsGet(fi, NULL) == (NTSTATUS_)0xC000000D);
    CHECK(pFlsAlloc(NULL, NULL) == (NTSTATUS_)0xC000000D);

    /* RTL_RWLOCK */
    pInitRes(&rwl);
    CHECK(rwl.active == 0 && rwl.shared_sem && rwl.excl_sem);
    CHECK(pAcqShared(&rwl, FALSE) && pAcqShared(&rwl, FALSE) && rwl.active == 2);
    CHECK(!pAcqExcl(&rwl, FALSE));                                                      /* readers inside */
    pRelRes(&rwl);
    pS2X(&rwl);                                                                         /* the only reader converts */
    CHECK(rwl.active == -1 && rwl.owner == (HANDLE)(ULONG_PTR)GetCurrentThreadId());
    CHECK(pAcqExcl(&rwl, FALSE) && rwl.active == -2 && pAcqShared(&rwl, FALSE) && rwl.active == -3);   /* the owner re-enters both ways */
    pRelRes(&rwl); pRelRes(&rwl);
    pX2S(&rwl);
    CHECK(rwl.active == 1 && rwl.owner == NULL);
    pRelRes(&rwl);
    CHECK(rwl.active == 0);
    HANDLE ts[6];
    for (int i = 0; i < 4; i++) ts[i] = thread(rwl_reader, NULL);
    for (int i = 4; i < 6; i++) ts[i] = thread(rwl_writer, NULL);
    for (int i = 0; i < 6; i++) join(ts[i]);
    CHECK(rwl.active == 0 && rwl.shared_waiters == 0 && rwl.excl_waiters == 0);
    pDelRes(&rwl);

    /* barriers: four threads, three phases; exactly one "last" per phase */
    CHECK(!InitializeSynchronizationBarrier(&bar, 0, -1) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pInitBarrier(&bar, 1, -2) == 0);   /* ntdll takes any spin count (583); kernel32 above validates */
    CHECK(InitializeSynchronizationBarrier(&bar, 4, 100));
    for (int i = 0; i < 4; i++) ts[i] = thread(barrier_thread, NULL);
    for (int i = 0; i < 4; i++) join(ts[i]);
    CHECK(bar_last == 3);
    CHECK(DeleteSynchronizationBarrier(&bar));
    CHECK(pInitBarrier(&bar, 1, 0) == 0 && pBarrier(&bar, 0) == TRUE && pBarrier(&bar, 2 /* BLOCK_ONLY */) == TRUE);   /* one thread: always last */
    pDelBarrier(&bar);

    /* clocks */
    LARGE_INTEGER c1, c2, f;
    CHECK(pQpf(&f) && f.QuadPart > 0 && pQpc(&c1) && QueryPerformanceCounter(&c2) && c2.QuadPart >= c1.QuadPart);
    FILETIME ft; GetSystemTimePreciseAsFileTime(&ft);
    LONGLONG pr = pPrecise(), k = (LONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    CHECK(pr >= k && pr - k < 10000000);
    ULONGLONG ub = 0, ub2 = 0;
    CHECK(pUnbiased(&ub) && QueryUnbiasedInterruptTime(&ub2) && ub > 0 && (ub2 > ub ? ub2 - ub : ub - ub2) < 10000000);
    CHECK(!pUnbiased(NULL));

    /* SLIST extras: a whole chain at once */
    SLIST_HEADER *h = _aligned_malloc(sizeof *h, 16); SLIST_ENTRY *e = _aligned_malloc(4 * sizeof *e, 16);
    InitializeSListHead(h);
    InterlockedPushEntrySList(h, &e[3]);
    e[0].Next = &e[1]; e[1].Next = &e[2];
    CHECK(pPushListEx(h, &e[0], &e[2], 3) == &e[3]);
    CHECK(pDepth(h) == 4 && pFirst(h) == &e[0] && e[2].Next == &e[3] && QueryDepthSList(h) == 4);
    CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "InterlockedPushListSListEx") != NULL);
    CHECK(InterlockedPopEntrySList(h) == &e[0] && InterlockedPopEntrySList(h) == &e[1] && pFirst(h) == &e[2]);
    InterlockedFlushSList(h);
    CHECK(pFirst(h) == NULL && pDepth(h) == 0);
    _aligned_free(e); _aligned_free(h);

    /* Expired / boundary absolute FILETIME timeouts must return STATUS_TIMEOUT promptly (audit High #13) */
    {
        NTSTATUS_ (WINAPI *pWaitAddr)(volatile void *, void *, SIZE_T, const LARGE_INTEGER *) = nt("RtlWaitOnAddress");
        NTSTATUS_ (WINAPI *pNtWait)(HANDLE, BOOLEAN, const LARGE_INTEGER *) = nt("NtWaitForSingleObject");
        CHECK(pWaitAddr && pNtWait);
        if (pWaitAddr && pNtWait) {
            volatile DWORD val = 7; DWORD cmp = 7;
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL);
            DWORD t0 = GetTickCount();
            for (int i = -10; i <= 50; i++) {
                FILETIME ft; GetSystemTimeAsFileTime(&ft);
                LARGE_INTEGER abs;
                abs.LowPart = ft.dwLowDateTime; abs.HighPart = (LONG)ft.dwHighDateTime;
                abs.QuadPart += (LONGLONG)i * 20;   /* sweeps right across current clock boundary */
                CHECK(pWaitAddr(&val, &cmp, sizeof val, &abs) == 0x102);
                if (ev) CHECK(pNtWait(ev, FALSE, &abs) == 0x102);
            }
            CHECK(GetTickCount() - t0 < 2000);
            if (ev) CloseHandle(ev);
        }
    }

    /* DeleteCriticalSection with unreadable non-NULL DebugInfo must not SIGSEGV (audit High #22) */
    {
        void *bad_dbg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_dbg != NULL);
        if (bad_dbg) {
            CRITICAL_SECTION bogus;
            memset(&bogus, 0, sizeof bogus);
            bogus.DebugInfo = (PRTL_CRITICAL_SECTION_DEBUG)bad_dbg;
            DeleteCriticalSection(&bogus);
            CHECK(bogus.DebugInfo == NULL);
            VirtualFree(bad_dbg, 0, MEM_RELEASE);
        }
        /* RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO allocates DebugInfo; DeleteCriticalSection frees it cleanly */
        CRITICAL_SECTION dbgcs;
        CHECK(pInitCSEx(&dbgcs, 100, 0x10000000) == 0);
        CHECK(dbgcs.DebugInfo != NULL && dbgcs.DebugInfo != (PRTL_CRITICAL_SECTION_DEBUG)(LONG_PTR)-1);
        DeleteCriticalSection(&dbgcs);
        CHECK(dbgcs.DebugInfo == NULL);
    }

    /* DeleteTimerQueueTimer async delete race: returning TRUE guarantees no callback runs later (audit Critical #8) */
    {
        HANDLE q = CreateTimerQueue();
        CHECK(q != NULL);
        if (q) {
            LONG any_uaf = 0;
            for (int i = 0; i < 150; i++) {
                struct dtimer_st *st = (struct dtimer_st *)calloc(1, sizeof *st);
                st->done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                HANDLE tm = NULL;
                CHECK(CreateTimerQueueTimer(&tm, q, dtimer_cb, st, (DWORD)(i % 3), 0, 0));
                if (i & 1) SwitchToThread();
                if (DeleteTimerQueueTimer(q, tm, NULL)) {
                    /* TRUE promises no callback is queued or running */
                    InterlockedExchange(&st->freed, 1);
                    if (i < 20) Sleep(5);
                    if (st->uaf) any_uaf++;
                    CloseHandle(st->done_ev);
                    free(st);
                } else {
                    CHECK(GetLastError() == ERROR_IO_PENDING);
                    WaitForSingleObject(st->done_ev, 5000);
                    CloseHandle(st->done_ev);
                    free(st);
                }
            }
            CHECK(any_uaf == 0);
            CHECK(DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE));
        }
    }
}

/* ------------------------------------------------------------------ the named namespace (session 1) */

/* Windows (a program in session 1): "x", "Local\x" and "Session\1\x" are one object of the session's namespace,
 * "Global\x" another one (\BaseNamedObjects), "Session\2\x" another session's; names and prefixes are case-sensitive.
 * Bug (topic 265): all prefixes were one namespace, so OpenMutex("Global\x") opened the program's own "x". */
static void nm(WCHAR *out, const char *pfx, const char *base)
{
    char b[200]; snprintf(b, sizeof b, "%s%sTtNs%lu", pfx, base, GetCurrentProcessId());
    MultiByteToWideChar(CP_ACP, 0, b, -1, out, 200);
}
static void test_named_namespaces(void)
{
    WCHAR plain[200], local[200], sess1[200], global[200], sess2[200], lower[200];
    nm(plain, "", "Mx"); nm(local, "Local\\", "Mx"); nm(sess1, "Session\\1\\", "Mx"); nm(global, "Global\\", "Mx");
    nm(sess2, "Session\\2\\", "Mx"); nm(lower, "", "mx");
    SetLastError(0xdeadbeef);
    HANDLE m = CreateMutexW(NULL, FALSE, plain);
    CHECK(m && GetLastError() == 0);
    /* the session's namespace: one object */
    HANDLE l = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, local), s1 = OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, sess1);
    CHECK(l && s1);
    CHECK(WaitForSingleObject(l, 0) == WAIT_OBJECT_0);   /* owned through one handle: owned through all */
    CHECK(ReleaseMutex(s1) && ReleaseMutex(m) == FALSE && GetLastError() == ERROR_NOT_OWNER);
    SetLastError(0xdeadbeef);
    HANDLE c = CreateMutexW(NULL, TRUE, sess1);   /* exists: opened, not owned */
    CHECK(c && GetLastError() == ERROR_ALREADY_EXISTS);
    SetLastError(0xdeadbeef); CHECK(!ReleaseMutex(c) && GetLastError() == ERROR_NOT_OWNER);
    CloseHandle(c); CloseHandle(l); CloseHandle(s1);
    /* the global namespace, another session's and other cases: not this object */
    SetLastError(0xdeadbeef); CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, global) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* sessions that do not exist (0 and 1 do): no directory (review 265 M1) */
    SetLastError(0xdeadbeef); CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, sess2) && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!CreateMutexW(NULL, FALSE, sess2) && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!CreateEventA(NULL, TRUE, FALSE, "Session\\12\\TtNsX") && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!CreateEventA(NULL, TRUE, FALSE, "Session\\x\\TtNsX") && GetLastError() == ERROR_PATH_NOT_FOUND);
    /* a prefix and no name: no object, not an unnamed one (review 265 R-L2) */
    static const char *const empty[] = { "Local\\", "Global\\", "Session\\1\\", "Session\\0\\" };
    for (int i = 0; i < 4; i++) {
        SetLastError(0xdeadbeef); CHECK(!CreateMutexA(NULL, FALSE, empty[i]) && GetLastError() == ERROR_INVALID_NAME);
        SetLastError(0xdeadbeef); CHECK(!OpenEventA(SYNCHRONIZE, FALSE, empty[i]) && GetLastError() == ERROR_INVALID_NAME);
        SetLastError(0xdeadbeef); CHECK(!CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, empty[i]) && GetLastError() == ERROR_INVALID_NAME);
        SetLastError(0xdeadbeef); CHECK(!CreateJobObjectA(NULL, empty[i]) && GetLastError() == ERROR_INVALID_NAME);
    }
    SetLastError(0xdeadbeef); CHECK(!CreateEventA(NULL, TRUE, FALSE, "Session\\01\\TtNsX") && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, lower) && GetLastError() == ERROR_FILE_NOT_FOUND);
    char ga[200]; snprintf(ga, sizeof ga, "Global\\MxTtNs%lu", GetCurrentProcessId());
    SetLastError(0xdeadbeef); CHECK(!OpenMutexA(SYNCHRONIZE, FALSE, ga) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* a global object of the same name is a new one, of any type; then both exist */
    SetLastError(0xdeadbeef);
    HANDLE g = CreateEventW(NULL, TRUE, FALSE, global);
    CHECK(g && GetLastError() == 0);
    SetLastError(0xdeadbeef); CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, global) && GetLastError() == ERROR_INVALID_HANDLE);   /* another type */
    HANDLE ge = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, TRUE, global);
    CHECK(ge != NULL);
    DWORD fl = 0; CHECK(ge && GetHandleInformation(ge, &fl) && (fl & HANDLE_FLAG_INHERIT));
    HANDLE m2 = OpenMutexW(SYNCHRONIZE, FALSE, plain);
    CHECK(m2 && GetHandleInformation(m2, &fl) && !(fl & HANDLE_FLAG_INHERIT));
    CloseHandle(m2);
    SetLastError(0xdeadbeef); CHECK(!OpenEventW(SYNCHRONIZE, FALSE, plain) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(SetEvent(ge) && WaitForSingleObject(g, 0) == WAIT_OBJECT_0);
    CloseHandle(ge); CloseHandle(g);
    SetLastError(0xdeadbeef); CHECK(!OpenEventW(SYNCHRONIZE, FALSE, global) && GetLastError() == ERROR_FILE_NOT_FOUND);   /* gone */
    /* semaphores, timers and file mappings: the same namespaces */
    WCHAR sp[200], sg[200], tp[200], tg[200], fp[200], fg[200], fl1[200];
    nm(sp, "", "Sx"); nm(sg, "Global\\", "Sx"); nm(tp, "Local\\", "Tx"); nm(tg, "Global\\", "Tx"); nm(fp, "", "Fx"); nm(fg, "Global\\", "Fx");
    nm(fl1, "Session\\1\\", "Fx");
    HANDLE s = CreateSemaphoreW(NULL, 1, 2, sp), t = CreateWaitableTimerW(NULL, TRUE, tp);
    HANDLE f = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, fp);
    CHECK(s && t && f);
    SetLastError(0xdeadbeef); CHECK(!OpenSemaphoreW(SYNCHRONIZE, FALSE, sg) && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!OpenWaitableTimerW(SYNCHRONIZE, FALSE, tg) && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, fg) && GetLastError() == ERROR_FILE_NOT_FOUND);
    HANDLE f2 = OpenFileMappingW(FILE_MAP_READ, FALSE, fl1);
    CHECK(f2 != NULL); CloseHandle(f2);
    SetLastError(0xdeadbeef);
    HANDLE fg2 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, fg);
    CHECK(fg2 && GetLastError() == 0); CloseHandle(fg2);
    CloseHandle(s); CloseHandle(t); CloseHandle(f);
    /* job objects: Local\ is the plain name, Global\ another */
    WCHAR jp[200], jl[200], jg[200];
    nm(jp, "", "Jx"); nm(jl, "Local\\", "Jx"); nm(jg, "Global\\", "Jx");
    HANDLE j = CreateJobObjectW(NULL, jp);
    CHECK(j != NULL);
    HANDLE jo = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, jl);
    CHECK(jo != NULL); CloseHandle(jo);
    SetLastError(0xdeadbeef); CHECK(!OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, jg) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* one key per object whatever prefix form names it: a job's name is taken for a mutex and the other way round
     * (review 265 M2: "Local\x" missed the job "x") */
    SetLastError(0xdeadbeef); CHECK(!CreateMutexW(NULL, FALSE, jl) && GetLastError() == ERROR_INVALID_HANDLE);
    WCHAR ml[200], mp[200]; nm(ml, "Local\\", "Jm"); nm(mp, "", "Jm");
    HANDLE jm = CreateMutexW(NULL, FALSE, ml);
    CHECK(jm != NULL);
    SetLastError(0xdeadbeef); CHECK(!CreateJobObjectW(NULL, mp) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef); CHECK(!OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, mp) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(jm);
    SetLastError(0xdeadbeef); CHECK(!CreateJobObjectA(NULL, "Session\\2\\TtNsJ") && GetLastError() == ERROR_PATH_NOT_FOUND);
    CloseHandle(j);
    /* Session\0\ is the global directory */
    WCHAR g0[200], gg[200]; nm(g0, "Session\\0\\", "G0"); nm(gg, "Global\\", "G0");
    HANDLE e0 = CreateEventW(NULL, TRUE, FALSE, g0), e1 = OpenEventW(EVENT_MODIFY_STATE, FALSE, gg);
    CHECK(e0 && e1);
    CHECK(e1 && SetEvent(e1) && WaitForSingleObject(e0, 0) == WAIT_OBJECT_0);
    CloseHandle(e0); CloseHandle(e1);
    /* misuse: NULL names */
    SetLastError(0xdeadbeef); CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!OpenMutexA(SYNCHRONIZE, FALSE, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!OpenEventW(SYNCHRONIZE, FALSE, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!OpenSemaphoreW(SYNCHRONIZE, FALSE, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(m);
    SetLastError(0xdeadbeef); CHECK(!OpenMutexW(SYNCHRONIZE, FALSE, local) && GetLastError() == ERROR_FILE_NOT_FOUND);   /* gone */
}

/* TITANIA_DEBUG=1 (run_tests.sh greps the log): opens, and creates of existing names or failing ones, name the
 * caller; a new object is not logged */
static int objtrace(void)
{
    HANDLE m = CreateMutexA(NULL, FALSE, "TtTraceMx");                       /* new: not logged */
    HANDLE e = CreateMutexW(NULL, FALSE, L"TtTraceMx");                      /* exists: logged */
    HANDLE x = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\TtTrace\"Q\x01\x00e9"); /* not found: logged, escaped */
    HANDLE y = OpenEventA(EVENT_MODIFY_STATE, FALSE, "TtTraceMx");           /* another type */
    HANDLE z = OpenMutexA(SYNCHRONIZE, FALSE, NULL);
    typedef LONG (WINAPI *open_t)(HANDLE *, ACCESS_MASK, void *);
    open_t nt_open = (open_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenMutant");
    if (!nt_open) return 1;
    UNICODE_STRING us; WCHAR nb[] = L"\\Sessions\\1\\BaseNamedObjects\\TtTraceMx";
    us.Buffer = nb; us.Length = (USHORT)(wcslen(nb) * 2); us.MaximumLength = us.Length + 2;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, 0, NULL, NULL);
    HANDLE n = NULL, g = NULL;
    LONG st = nt_open(&n, SYNCHRONIZE, &oa);
    WCHAR gb[] = L"\\BaseNamedObjects\\TtTraceMx";   /* the global directory: not the session's object */
    us.Buffer = gb; us.Length = (USHORT)(wcslen(gb) * 2); us.MaximumLength = us.Length + 2;
    LONG stg = nt_open(&g, SYNCHRONIZE, &oa);
    /* garbage attributes: the call fails (no out pointer first), the trace reads nothing it cannot (review 265 L4) */
    LONG stx = nt_open(NULL, SYNCHRONIZE, (void *)(ULONG_PTR)0x10);
    OBJECT_ATTRIBUTES bad; InitializeObjectAttributes(&bad, (UNICODE_STRING *)(ULONG_PTR)0x20, 0, (HANDLE)(ULONG_PTR)0xdead0, NULL);
    LONG sty = nt_open(NULL, SYNCHRONIZE, &bad);
    printf("objtrace: %p %p %p %p %p %lx %p %lx %lx %lx\n", m, e, x, y, z, (unsigned long)st, n, (unsigned long)stg,
           (unsigned long)stx, (unsigned long)sty);
    if (!m || !e || x || y || z || st || !n || stg != (LONG)0xC0000034 || stx != (LONG)0xC0000005 || sty != (LONG)0xC0000005) return 1;
    printf("OBJTRACE %s\n", sizeof(void *) == 8 ? "x64" : "i386");
    return 0;
}

/* A service (session 0, TITANIA_SERVICE set by the SCM): its "x" and "Local\x" are the global "Global\x" a session-1
 * client opens, its "Session\1\x" the client's "x" (review 265 H2: the split left services alone in their own space). */
static int svcns_child(const char *tag)
{
    char a[120], b[120];
    snprintf(a, sizeof a, "TtSvcMx%s", tag);
    HANDLE m = CreateMutexA(NULL, FALSE, a);
    if (!m || GetLastError()) return 10;
    snprintf(b, sizeof b, "Global\\TtSvcMx%s", tag);
    HANDLE g = OpenMutexA(SYNCHRONIZE, FALSE, b);
    snprintf(b, sizeof b, "Local\\TtSvcMx%s", tag);
    HANDLE l = OpenMutexA(SYNCHRONIZE, FALSE, b);
    if (!g || !l) return 11;
    snprintf(b, sizeof b, "TtSvcGo%s", tag);   /* the client's session event: not in the service's namespace */
    SetLastError(0xdeadbeef);
    if (OpenEventA(SYNCHRONIZE, FALSE, b) || GetLastError() != ERROR_FILE_NOT_FOUND) return 12;
    snprintf(b, sizeof b, "Session\\1\\TtSvcGo%s", tag);
    HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, b);
    snprintf(b, sizeof b, "Session\\1\\TtSvcRdy%s", tag);
    HANDLE rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, b);
    if (!go || !rdy) return 13;
    /* ntdll relative to the named-object directory: a service's is \BaseNamedObjects (review 265 R-L1) */
    typedef LONG (WINAPI *dir_t)(HANDLE *);
    typedef LONG (WINAPI *open_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
    dir_t get_dir = (dir_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "BaseGetNamedObjectDirectory");
    open_t nt_open = (open_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenMutant");
    HANDLE dir = NULL, rel = NULL;
    if (!get_dir || !nt_open || get_dir(&dir) || !dir) return 15;
    WCHAR wn[120]; MultiByteToWideChar(CP_ACP, 0, a, -1, wn, 120);
    UNICODE_STRING us; us.Buffer = wn; us.Length = (USHORT)(wcslen(wn) * 2); us.MaximumLength = us.Length + 2;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, 0, dir, NULL);
    if (nt_open(&rel, SYNCHRONIZE, &oa) || !rel) return 16;
    CloseHandle(rel);
    /* review 265b M1, 277 M1: a service's child is in its token's session: CreateProcess and CreateProcessAsUser with a
     * duplicate of the service's own token give session 0; WTSQueryUserToken's token, or one moved with
     * SetTokenInformation(TokenSessionId), session 1 */
    typedef BOOL (WINAPI *wtsq_t)(ULONG, HANDLE *);
    wtsq_t wtsq = (wtsq_t)GetProcAddress(LoadLibraryA("wtsapi32.dll"), "WTSQueryUserToken");
    HANDLE tok = NULL, own = NULL, dup = NULL, moved = NULL;
    if (!wtsq || !wtsq(1, &tok) || !tok) return 17;
    DWORD console = 1;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own) ||
        !DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dup) ||
        !DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &moved) ||
        !SetTokenInformation(moved, TokenSessionId, &console, sizeof console)) return 22;
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    HANDLE toks[4] = { NULL, tok, dup, moved };
    for (int i = 0; i < 4; i++) {
        int user = toks[i] == tok || toks[i] == moved;
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" svcgc %lu%d %d", self, strtoul(tag, NULL, 10), i, user);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
        if (!(toks[i] ? CreateProcessAsUserW(toks[i], NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)
                      : CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))) return 18;
        DWORD code = 99;
        WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        if (code) { printf("service grandchild %d: %lu\n", i, code); return 19; }
    }
    CloseHandle(tok); CloseHandle(own); CloseHandle(dup); CloseHandle(moved);
    SetEvent(rdy);
    if (WaitForSingleObject(go, 20000)) return 14;
    return 0;
}
/* a service's child: "x" is the global "Global\x" in session 0 (user 0), not in session 1 (CreateProcessAsUser) */
static int svcgc_child(const char *tag, int user)
{
    char a[120], b[120];
    snprintf(a, sizeof a, "TtSvcGc%s", tag);
    HANDLE m = CreateMutexA(NULL, FALSE, a);
    if (!m || GetLastError()) return 20;
    snprintf(b, sizeof b, "Global\\TtSvcGc%s", tag);
    SetLastError(0xdeadbeef);
    HANDLE g = OpenMutexA(SYNCHRONIZE, FALSE, b);
    if (user ? g || GetLastError() != ERROR_FILE_NOT_FOUND : !g) return 21;
    /* review 277 L1: a session-0 child runs as LocalSystem (SeTcbPrivilege): it has the user's token, a session-1 one not */
    typedef BOOL (WINAPI *wtsq_t)(ULONG, HANDLE *);
    wtsq_t wtsq = (wtsq_t)GetProcAddress(LoadLibraryA("wtsapi32.dll"), "WTSQueryUserToken");
    HANDLE tok = NULL;
    SetLastError(0xdeadbeef);
    BOOL ok = wtsq && wtsq(1, &tok);
    if (user ? ok || GetLastError() != 1314 /* ERROR_PRIVILEGE_NOT_HELD */ : !ok || !tok) return 23;
    if (tok) CloseHandle(tok);
    return 0;
}
static void test_service_namespace(const char *self)
{
    char tag[32], v[160], cmd[400];
    snprintf(tag, sizeof tag, "%lu", GetCurrentProcessId());
    snprintf(v, sizeof v, "TtSvcGo%s", tag);
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, v);
    snprintf(v, sizeof v, "TtSvcRdy%s", tag);
    HANDLE rdy = CreateEventA(NULL, TRUE, FALSE, v);
    CHECK(go && rdy);
    snprintf(cmd, sizeof cmd, "\"%s\" svcns %s", self, tag);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    SetEnvironmentVariableA("TITANIA_SERVICE", "TitaniaTestNsService");
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableA("TITANIA_SERVICE", NULL);
    CHECK(ok);
    if (!ok) return;
    HANDLE w[2] = { rdy, pi.hProcess };
    CHECK(WaitForMultipleObjects(2, w, FALSE, 20000) == WAIT_OBJECT_0);
    snprintf(v, sizeof v, "Global\\TtSvcMx%s", tag);
    HANDLE m = OpenMutexA(SYNCHRONIZE, FALSE, v);
    CHECK(m != NULL);
    snprintf(v, sizeof v, "TtSvcMx%s", tag);
    SetLastError(0xdeadbeef); CHECK(!OpenMutexA(SYNCHRONIZE, FALSE, v) && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetEvent(go);
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code));
    if (code) printf("service child: %lu\n", code);
    CHECK(code == 0);
    if (m) CloseHandle(m);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(go); CloseHandle(rdy);
}

/* SRWLOCK writer fairness, TryAcquireSRWLock* under queued writer, and SleepConditionVariableSRW stress */
static SRWLOCK srw_fair_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE srw_fair_cv = CONDITION_VARIABLE_INIT;
static volatile LONG srw_active_readers, srw_active_writers, srw_violations, srw_stop, srw_writes_done, srw_reads_done;
static DWORD WINAPI srw_reader_thr(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&srw_stop, 0, 0)) {
        AcquireSRWLockShared(&srw_fair_lock);
        InterlockedIncrement(&srw_active_readers);
        if (InterlockedCompareExchange(&srw_active_writers, 0, 0) != 0) InterlockedIncrement(&srw_violations);
        InterlockedIncrement(&srw_reads_done);
        InterlockedDecrement(&srw_active_readers);
        ReleaseSRWLockShared(&srw_fair_lock);
    }
    return 0;
}
static DWORD WINAPI srw_writer_thr(void *arg)
{
    int iters = (int)(INT_PTR)arg;
    for (int i = 0; i < iters; i++) {
        AcquireSRWLockExclusive(&srw_fair_lock);
        LONG w = InterlockedIncrement(&srw_active_writers);
        if (w != 1 || InterlockedCompareExchange(&srw_active_readers, 0, 0) != 0) InterlockedIncrement(&srw_violations);
        InterlockedIncrement(&srw_writes_done);
        InterlockedDecrement(&srw_active_writers);
        ReleaseSRWLockExclusive(&srw_fair_lock);
        if ((i & 7) == 0) Sleep(0);
    }
    return 0;
}
static SRWLOCK srw_block_lock = SRWLOCK_INIT;
static HANDLE srw_block_ev;
static DWORD WINAPI srw_queued_writer(void *arg)
{
    (void)arg;
    SetEvent(srw_block_ev);
    AcquireSRWLockExclusive(&srw_block_lock);
    ReleaseSRWLockExclusive(&srw_block_lock);
    return 0;
}
static DWORD WINAPI srw_cv_shared_waiter(void *arg)
{
    volatile LONG *ready = (volatile LONG *)arg;
    AcquireSRWLockShared(&srw_fair_lock);
    while (!InterlockedCompareExchange(ready, 0, 0))
        SleepConditionVariableSRW(&srw_fair_cv, &srw_fair_lock, 5000, CONDITION_VARIABLE_LOCKMODE_SHARED);
    if (InterlockedCompareExchange(&srw_active_writers, 0, 0) != 0) InterlockedIncrement(&srw_violations);
    ReleaseSRWLockShared(&srw_fair_lock);
    return 0;
}
static void test_srw_fairness(void)
{
    /* 1. TryAcquireSRWLockShared must yield once an exclusive writer is queued behind a shared reader */
    InitializeSRWLock(&srw_block_lock);
    srw_block_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    AcquireSRWLockShared(&srw_block_lock);
    HANDLE w = thread(srw_queued_writer, NULL);
    WaitForSingleObject(srw_block_ev, 5000);
    /* Wait briefly for the writer to finish its fast spin and register WRITER_WAITING */
    BOOLEAN blocked = FALSE;
    for (int i = 0; i < 200; i++) {
        if (!TryAcquireSRWLockShared(&srw_block_lock)) { blocked = TRUE; break; }
        ReleaseSRWLockShared(&srw_block_lock);
        Sleep(1);
    }
    CHECK(blocked);
    CHECK(!TryAcquireSRWLockExclusive(&srw_block_lock));
    ReleaseSRWLockShared(&srw_block_lock);
    join(w);
    CloseHandle(srw_block_ev);
    CHECK(TryAcquireSRWLockExclusive(&srw_block_lock));
    ReleaseSRWLockExclusive(&srw_block_lock);

    /* 2. Writer fairness & mutual exclusion under heavy continuous reader pressure */
    InitializeSRWLock(&srw_fair_lock);
    srw_active_readers = srw_active_writers = srw_violations = srw_stop = srw_writes_done = srw_reads_done = 0;
    HANDLE readers[6], writers[2];
    for (int i = 0; i < 6; i++) readers[i] = thread(srw_reader_thr, NULL);
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 2; i++) writers[i] = thread(srw_writer_thr, (void *)(INT_PTR)200);
    for (int i = 0; i < 2; i++) join(writers[i]);
    DWORD elapsed = GetTickCount() - t0;
    InterlockedExchange(&srw_stop, 1);
    for (int i = 0; i < 6; i++) join(readers[i]);
    CHECK(srw_writes_done == 400);
    CHECK(srw_reads_done > 0);
    CHECK(srw_violations == 0);
    CHECK(elapsed < 10000);

    /* 3. SleepConditionVariableSRW in SHARED mode with WakeAllConditionVariable + exclusive producer */
    InitializeConditionVariable(&srw_fair_cv);
    volatile LONG ready = 0;
    HANDLE cw[4];
    for (int i = 0; i < 4; i++) cw[i] = thread(srw_cv_shared_waiter, (void *)&ready);
    Sleep(20);
    AcquireSRWLockExclusive(&srw_fair_lock);
    InterlockedExchange(&ready, 1);
    WakeAllConditionVariable(&srw_fair_cv);
    ReleaseSRWLockExclusive(&srw_fair_lock);
    for (int i = 0; i < 4; i++) join(cw[i]);
    CHECK(srw_violations == 0);
}

/* ------------------------------------------------------------------ WaitOnAddress per-address FIFO, collision isolation, stress, lazy clock */
struct woa_single_ctx {
    volatile LONG *word;
    volatile LONG *ready;
    volatile LONG *woken;
};
static DWORD WINAPI woa_single_waiter(void *p)
{
    struct woa_single_ctx *c = (struct woa_single_ctx *)p;
    LONG zero = 0;
    InterlockedIncrement(c->ready);
    BOOL ok = WaitOnAddress(c->word, &zero, sizeof zero, 5000);
    if (ok) InterlockedIncrement(c->woken);
    return ok ? 0 : 1;
}
struct woa_stress_ctx {
    volatile LONG jobs;
    volatile LONG consumed;
    volatile LONG done;
    volatile LONG timeouts;
};
static DWORD WINAPI woa_stress_worker(void *p)
{
    struct woa_stress_ctx *c = (struct woa_stress_ctx *)p;
    for (;;) {
        LONG cur = InterlockedCompareExchange(&c->jobs, 0, 0);
        if (cur > 0) {
            if (InterlockedCompareExchange(&c->jobs, cur - 1, cur) == cur) {
                InterlockedIncrement(&c->consumed);
                continue;
            }
            continue;
        }
        if (InterlockedCompareExchange(&c->done, 0, 0)) break;
        LONG zero = 0;
        if (!WaitOnAddress(&c->jobs, &zero, sizeof zero, 5)) {
            if (GetLastError() == ERROR_TIMEOUT) InterlockedIncrement(&c->timeouts);
        }
    }
    return 0;
}
static DWORD WINAPI woa_term_waiter(void *p)
{
    volatile LONG *w = (volatile LONG *)p;
    LONG zero = 0;
    return WaitOnAddress(w, &zero, sizeof zero, INFINITE) ? 0 : 1;
}
static void CALLBACK woa_noop_apc(ULONG_PTR p) { (void)p; }
static DWORD WINAPI woa_apc_nudger(void *p)
{
    HANDLE h = (HANDLE)p;
    Sleep(100);
    QueueUserAPC(woa_noop_apc, h, 0);
    return 0;
}
static unsigned woa_bucket_idx(const void *a)
{
#ifdef _WIN64
    unsigned long long x = (unsigned long long)(ULONG_PTR)a;
    x ^= x >> 17; x *= 0x9E3779B97F4A7C15ULL;
    return (unsigned)(x >> 54);
#else
    unsigned int x = (unsigned int)(ULONG_PTR)a;
    x ^= x >> 17; x *= 0x9E3779B1U;
    return (unsigned)(x >> 22);
#endif
}
static void test_wait_on_address_fifo_and_stress(void)
{
    /* 1. WakeByAddressSingle must wake strictly 1 of 8 waiting threads (no thundering herd) */
    volatile LONG single_word = 0, ready = 0, woken = 0;
    struct woa_single_ctx ctx = { &single_word, &ready, &woken };
    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = thread(woa_single_waiter, &ctx);
    for (int i = 0; i < 500 && InterlockedCompareExchange(&ready, 0, 0) < 8; i++) Sleep(1);
    Sleep(40);   /* let all 8 enter the bucket queue */
    CHECK(InterlockedCompareExchange(&woken, 0, 0) == 0);
    for (int k = 1; k <= 3; k++) {
        WakeByAddressSingle((void *)&single_word);
        for (int i = 0; i < 200 && InterlockedCompareExchange(&woken, 0, 0) < k; i++) Sleep(1);
        Sleep(25);
        CHECK(InterlockedCompareExchange(&woken, 0, 0) == k);
    }
    InterlockedExchange(&single_word, 1);
    WakeByAddressAll((void *)&single_word);
    for (int i = 0; i < 8; i++) join(th[i]);
    CHECK(InterlockedCompareExchange(&woken, 0, 0) == 8);

    /* 2. Hash-colliding addresses in the same bucket must NOT spuriously wake each other */
    static volatile LONG pool[4096];
    volatile LONG *addr_a = NULL, *addr_b = NULL;
    unsigned b0 = woa_bucket_idx((const void *)&pool[0]);
    for (int i = 1; i < 4096; i++) {
        if (woa_bucket_idx((const void *)&pool[i]) == b0) { addr_a = &pool[0]; addr_b = &pool[i]; break; }
    }
    CHECK(addr_a != NULL && addr_b != NULL && addr_a != addr_b);
    if (addr_a && addr_b) {
        *addr_a = 0; *addr_b = 0;
        volatile LONG ra = 0, wa = 0, rb = 0, wb = 0;
        struct woa_single_ctx ca = { addr_a, &ra, &wa }, cb = { addr_b, &rb, &wb };
        HANDLE ta[2], tb[2];
        for (int i = 0; i < 2; i++) { ta[i] = thread(woa_single_waiter, &ca); tb[i] = thread(woa_single_waiter, &cb); }
        for (int i = 0; i < 500 && (InterlockedCompareExchange(&ra, 0, 0) < 2 || InterlockedCompareExchange(&rb, 0, 0) < 2); i++) Sleep(1);
        Sleep(40);
        WakeByAddressSingle((void *)addr_a);
        for (int i = 0; i < 200 && InterlockedCompareExchange(&wa, 0, 0) < 1; i++) Sleep(1);
        Sleep(25);
        CHECK(InterlockedCompareExchange(&wa, 0, 0) == 1);
        CHECK(InterlockedCompareExchange(&wb, 0, 0) == 0);
        WakeByAddressAll((void *)addr_a);
        for (int i = 0; i < 200 && InterlockedCompareExchange(&wa, 0, 0) < 2; i++) Sleep(1);
        Sleep(25);
        CHECK(InterlockedCompareExchange(&wa, 0, 0) == 2);
        CHECK(InterlockedCompareExchange(&wb, 0, 0) == 0);
        WakeByAddressAll((void *)addr_b);
        for (int i = 0; i < 2; i++) { join(ta[i]); join(tb[i]); }
        CHECK(InterlockedCompareExchange(&wb, 0, 0) == 2);
    }

    /* 3. TerminateThread on a thread blocked in WaitOnAddress unlinks its stack waiter cleanly */
    {
        volatile LONG tw = 0;
        HANDLE dead = thread(woa_term_waiter, (void *)&tw);
        Sleep(30);
        CHECK(TerminateThread(dead, 42));
        CHECK(WaitForSingleObject(dead, 5000) == WAIT_OBJECT_0);
        CloseHandle(dead);
        volatile LONG lr = 0, lw = 0;
        struct woa_single_ctx lc = { &tw, &lr, &lw };
        HANDLE live = thread(woa_single_waiter, &lc);
        for (int i = 0; i < 500 && InterlockedCompareExchange(&lr, 0, 0) < 1; i++) Sleep(1);
        Sleep(25);
        InterlockedExchange(&tw, 1);
        WakeByAddressSingle((void *)&tw);
        join(live);
        CHECK(InterlockedCompareExchange(&lw, 0, 0) == 1);
    }

    /* 4. High-contention 8-thread WaitOnAddress + WakeByAddressSingle/All + timeout stress */
    {
        struct woa_stress_ctx sc = { 0, 0, 0, 0 };
        HANDLE wth[8];
        for (int i = 0; i < 8; i++) wth[i] = thread(woa_stress_worker, &sc);
        LONG produced = 0;
        for (int r = 0; r < 1500; r++) {
            if ((r & 7) == 0) {
                InterlockedExchangeAdd(&sc.jobs, 4);
                produced += 4;
                WakeByAddressAll((void *)&sc.jobs);
            } else {
                InterlockedIncrement(&sc.jobs);
                produced++;
                WakeByAddressSingle((void *)&sc.jobs);
            }
            if ((r & 63) == 63) Sleep(1);
        }
        for (int i = 0; i < 5000 && InterlockedCompareExchange(&sc.consumed, 0, 0) < produced; i++) {
            WakeByAddressAll((void *)&sc.jobs);
            Sleep(1);
        }
        InterlockedExchange(&sc.done, 1);
        WakeByAddressAll((void *)&sc.jobs);
        for (int i = 0; i < 8; i++) join(wth[i]);
        CHECK(InterlockedCompareExchange(&sc.consumed, 0, 0) == produced);
    }

    /* 5. Timed WaitForSingleObject / WaitForMultipleObjects accuracy after lazy ms_now() */
    {
        HANDLE e1 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE e2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE hs[2] = { e1, e2 };
        DWORD t0 = GetTickCount();
        CHECK(WaitForSingleObject(e1, 30) == WAIT_TIMEOUT);
        DWORD dt = GetTickCount() - t0;
        CHECK(dt >= 20 && dt < 2000);
        t0 = GetTickCount();
        CHECK(WaitForMultipleObjects(2, hs, FALSE, 30) == WAIT_TIMEOUT);
        dt = GetTickCount() - t0;
        CHECK(dt >= 20 && dt < 2000);
        SetEvent(e1);
        t0 = GetTickCount();
        CHECK(WaitForMultipleObjects(2, hs, TRUE, 30) == WAIT_TIMEOUT);
        dt = GetTickCount() - t0;
        CHECK(dt >= 20 && dt < 2000);
        SetEvent(e2);
        CHECK(WaitForMultipleObjects(2, hs, TRUE, 5000) == WAIT_OBJECT_0);
        CloseHandle(e1); CloseHandle(e2);
    }

    /* 6. Spurious wake_seq wakeup (QueueUserAPC during non-alertable timed wait) must NOT extend
     * deadline to ~2x timeout in wait_core or WaitOnAddress (review 355 H2). */
    {
        HANDLE self_dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
        if (self_dup) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE nt = thread(woa_apc_nudger, self_dup);
            DWORD t0 = GetTickCount();
            CHECK(WaitForSingleObject(ev, 200) == WAIT_TIMEOUT);
            DWORD dt = GetTickCount() - t0;
            join(nt);
            SleepEx(0, TRUE);   /* drain queued APC */
            CHECK(dt >= 160 && dt < 270);
            CloseHandle(ev);

            volatile LONG w = 0;
            LONG zero = 0;
            nt = thread(woa_apc_nudger, self_dup);
            t0 = GetTickCount();
            CHECK(!WaitOnAddress(&w, &zero, sizeof zero, 200) && GetLastError() == ERROR_TIMEOUT);
            dt = GetTickCount() - t0;
            join(nt);
            SleepEx(0, TRUE);   /* drain queued APC */
            CHECK(dt >= 160 && dt < 270);
            CloseHandle(self_dup);
        }
    }
}

/* Topic 360: CONDITION_VARIABLE per-CV FIFO, high-contention CS/SRW stress, deadline accuracy,
 * RtlSleepConditionVariable* LastError invariance, and EnterSynchronizationBarrier phase/delete stress. */
struct cv_single_ctx {
    CONDITION_VARIABLE *cv;
    SRWLOCK *srw;
    volatile LONG *ready;
    volatile LONG *woken;
    volatile LONG *stop;
};
static DWORD WINAPI cv_single_waiter(void *p)
{
    struct cv_single_ctx *c = (struct cv_single_ctx *)p;
    AcquireSRWLockExclusive(c->srw);
    InterlockedIncrement(c->ready);
    BOOL ok = SleepConditionVariableSRW(c->cv, c->srw, 10000, 0);
    if (ok) InterlockedIncrement(c->woken);
    ReleaseSRWLockExclusive(c->srw);
    return ok ? 0 : 1;
}
struct cv_stress_ctx {
    CONDITION_VARIABLE cv;
    SRWLOCK srw;
    CRITICAL_SECTION cs;
    int use_cs;
    int pending;
    int done;
    volatile LONG consumed;
    volatile LONG errors;
};
static DWORD WINAPI cv_stress_consumer(void *p)
{
    struct cv_stress_ctx *c = (struct cv_stress_ctx *)p;
    for (;;) {
        if (c->use_cs) EnterCriticalSection(&c->cs);
        else AcquireSRWLockExclusive(&c->srw);
        while (c->pending == 0 && !c->done) {
            BOOL ok = c->use_cs ? SleepConditionVariableCS(&c->cv, &c->cs, 5000)
                                : SleepConditionVariableSRW(&c->cv, &c->srw, 5000, 0);
            if (!ok) { InterlockedIncrement(&c->errors); break; }
        }
        int got = 0;
        if (c->pending > 0) { c->pending--; got = 1; }
        int fin = (c->done && c->pending == 0);
        if (c->use_cs) LeaveCriticalSection(&c->cs);
        else ReleaseSRWLockExclusive(&c->srw);
        if (got) InterlockedIncrement(&c->consumed);
        if (fin) break;
    }
    return 0;
}
struct cv_stress_prod_arg { struct cv_stress_ctx *c; int count; };
static DWORD WINAPI cv_stress_producer(void *p)
{
    struct cv_stress_prod_arg *a = (struct cv_stress_prod_arg *)p;
    struct cv_stress_ctx *c = a->c;
    for (int i = 0; i < a->count; i++) {
        if (c->use_cs) EnterCriticalSection(&c->cs);
        else AcquireSRWLockExclusive(&c->srw);
        c->pending++;
        if (c->use_cs) LeaveCriticalSection(&c->cs);
        else ReleaseSRWLockExclusive(&c->srw);
        if ((i & 7) == 7) WakeAllConditionVariable(&c->cv);
        else WakeConditionVariable(&c->cv);
    }
    return 0;
}
struct bar_stress_ctx {
    SYNCHRONIZATION_BARRIER bar;
    int phases;
    DWORD flags;
    volatile LONG last_count;
    volatile LONG phase_vals[4];
    volatile LONG errors;
};
struct bar_worker_arg { struct bar_stress_ctx *c; int id; };
static DWORD WINAPI bar_stress_worker(void *p)
{
    struct bar_worker_arg *a = (struct bar_worker_arg *)p;
    struct bar_stress_ctx *c = a->c;
    for (int ph = 1; ph <= c->phases; ph++) {
        InterlockedExchange(&c->phase_vals[a->id], ph);
        if (EnterSynchronizationBarrier(&c->bar, c->flags)) InterlockedIncrement(&c->last_count);
        for (int j = 0; j < 4; j++)
            if (InterlockedCompareExchange(&c->phase_vals[j], 0, 0) < ph) InterlockedIncrement(&c->errors);
        if (EnterSynchronizationBarrier(&c->bar, c->flags)) InterlockedIncrement(&c->last_count);
    }
    return 0;
}
struct bar_del_ctx {
    SYNCHRONIZATION_BARRIER *b;
    volatile LONG ready;
    volatile LONG trues;
};
static DWORD WINAPI bar_delete_worker(void *p)
{
    struct bar_del_ctx *c = (struct bar_del_ctx *)p;
    InterlockedIncrement(&c->ready);
    if (EnterSynchronizationBarrier(c->b, SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY))
        InterlockedIncrement(&c->trues);
    return 0;
}
static void test_condvar_fifo_and_barrier_stress(void)
{
    /* 1. WakeConditionVariable must wake strictly 1 of 8 waiting threads (no thundering herd) */
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
    SRWLOCK srw = SRWLOCK_INIT;
    volatile LONG ready = 0, woken = 0, stop = 0;
    struct cv_single_ctx sctx = { &cv, &srw, &ready, &woken, &stop };
    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = thread(cv_single_waiter, &sctx);
    for (int i = 0; i < 500 && InterlockedCompareExchange(&ready, 0, 0) < 8; i++) Sleep(1);
    /* Acquiring & releasing srw guarantees all 8 waiters have enqueued and released srw */
    AcquireSRWLockExclusive(&srw); ReleaseSRWLockExclusive(&srw);
    Sleep(30);
    CHECK(InterlockedCompareExchange(&woken, 0, 0) == 0);
    for (int k = 1; k <= 4; k++) {
        WakeConditionVariable(&cv);
        for (int i = 0; i < 200 && InterlockedCompareExchange(&woken, 0, 0) < k; i++) Sleep(1);
        Sleep(20);
        CHECK(InterlockedCompareExchange(&woken, 0, 0) == k);
    }
    WakeAllConditionVariable(&cv);
    for (int i = 0; i < 8; i++) join(th[i]);
    CHECK(InterlockedCompareExchange(&woken, 0, 0) == 8);

    /* 2. High-contention producer/consumer CV stress for both SRWLOCK and CRITICAL_SECTION */
    for (int use_cs = 0; use_cs <= 1; use_cs++) {
        struct cv_stress_ctx c;
        memset(&c, 0, sizeof c);
        InitializeConditionVariable(&c.cv);
        InitializeSRWLock(&c.srw);
        InitializeCriticalSection(&c.cs);
        c.use_cs = use_cs;
        HANDLE cons[4], prods[2];
        struct cv_stress_prod_arg pa[2] = { { &c, 1000 }, { &c, 1000 } };
        for (int i = 0; i < 4; i++) cons[i] = thread(cv_stress_consumer, &c);
        for (int i = 0; i < 2; i++) prods[i] = thread(cv_stress_producer, &pa[i]);
        for (int i = 0; i < 2; i++) join(prods[i]);
        if (use_cs) EnterCriticalSection(&c.cs);
        else AcquireSRWLockExclusive(&c.srw);
        c.done = 1;
        if (use_cs) LeaveCriticalSection(&c.cs);
        else ReleaseSRWLockExclusive(&c.srw);
        WakeAllConditionVariable(&c.cv);
        for (int i = 0; i < 4; i++) join(cons[i]);
        CHECK(c.consumed == 2000 && c.errors == 0 && c.pending == 0);
        DeleteCriticalSection(&c.cs);
    }

    /* 3. CV timeout deadline accuracy under spurious QueueUserAPC + RtlSleepConditionVariable* LastError invariance */
    {
        HANDLE self_dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
        if (self_dup) {
            CONDITION_VARIABLE dcv = CONDITION_VARIABLE_INIT;
            SRWLOCK dsrw = SRWLOCK_INIT;
            CRITICAL_SECTION dcs; InitializeCriticalSection(&dcs);
            HANDLE nudger = thread(woa_apc_nudger, self_dup);
            AcquireSRWLockExclusive(&dsrw);
            DWORD t0 = GetTickCount();
            CHECK(!SleepConditionVariableSRW(&dcv, &dsrw, 200, 0) && GetLastError() == ERROR_TIMEOUT);
            DWORD dt = GetTickCount() - t0;
            ReleaseSRWLockExclusive(&dsrw);
            join(nudger); SleepEx(0, TRUE);
            CHECK(dt >= 160 && dt < 270);

            nudger = thread(woa_apc_nudger, self_dup);
            EnterCriticalSection(&dcs);
            t0 = GetTickCount();
            CHECK(!SleepConditionVariableCS(&dcv, &dcs, 200) && GetLastError() == ERROR_TIMEOUT);
            dt = GetTickCount() - t0;
            LeaveCriticalSection(&dcs);
            join(nudger); SleepEx(0, TRUE);
            CHECK(dt >= 160 && dt < 270);

            /* RtlSleepConditionVariable*: zero/past/relative NT timeout must return STATUS_TIMEOUT and preserve LastError */
            NTSTATUS_ (WINAPI *pSleepSRW)(CONDITION_VARIABLE *, SRWLOCK *, LARGE_INTEGER *, ULONG) = nt("RtlSleepConditionVariableSRW");
            NTSTATUS_ (WINAPI *pSleepCS)(CONDITION_VARIABLE *, CRITICAL_SECTION *, LARGE_INTEGER *) = nt("RtlSleepConditionVariableCS");
            if (pSleepSRW && pSleepCS) {
                LARGE_INTEGER zero = { .QuadPart = 0 }, past = { .QuadPart = 1000 }, rel = { .QuadPart = -10 * 10000 };
                AcquireSRWLockExclusive(&dsrw);
                SetLastError(0xdeadbeef); CHECK(pSleepSRW(&dcv, &dsrw, &zero, 0) == 0x102 && GetLastError() == 0xdeadbeef);
                SetLastError(0xdeadbeef); CHECK(pSleepSRW(&dcv, &dsrw, &past, 0) == 0x102 && GetLastError() == 0xdeadbeef);
                SetLastError(0xdeadbeef); CHECK(pSleepSRW(&dcv, &dsrw, &rel, 0) == 0x102 && GetLastError() == 0xdeadbeef);
                ReleaseSRWLockExclusive(&dsrw);
                EnterCriticalSection(&dcs); EnterCriticalSection(&dcs);
                SetLastError(0xdeadbeef); CHECK(pSleepCS(&dcv, &dcs, &zero) == 0x102 && GetLastError() == 0xdeadbeef && dcs.RecursionCount == 2);
                SetLastError(0xdeadbeef); CHECK(pSleepCS(&dcv, &dcs, &rel) == 0x102 && GetLastError() == 0xdeadbeef && dcs.RecursionCount == 2);
                LeaveCriticalSection(&dcs); LeaveCriticalSection(&dcs);
            }
            DeleteCriticalSection(&dcs);
            CloseHandle(self_dup);
        }
    }

    /* 4. EnterSynchronizationBarrier multi-thread phase stress (default spin, BLOCK_ONLY, SPIN_ONLY, NO_DELETE) */
    DWORD modes[4] = { 0, SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY, SYNCHRONIZATION_BARRIER_FLAGS_SPIN_ONLY, SYNCHRONIZATION_BARRIER_FLAGS_NO_DELETE };
    for (int m = 0; m < 4; m++) {
        struct bar_stress_ctx bctx;
        memset(&bctx, 0, sizeof bctx);
        bctx.phases = (modes[m] == SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY) ? 200 : 400;
        bctx.flags = modes[m];
        CHECK(InitializeSynchronizationBarrier(&bctx.bar, 4, modes[m] == 0 ? 500 : -1));
        struct bar_worker_arg args[4];
        HANDLE bw[4];
        for (int i = 0; i < 4; i++) { args[i].c = &bctx; args[i].id = i; bw[i] = thread(bar_stress_worker, &args[i]); }
        for (int i = 0; i < 4; i++) join(bw[i]);
        CHECK(bctx.last_count == bctx.phases * 2 && bctx.errors == 0);
        CHECK(DeleteSynchronizationBarrier(&bctx.bar));
    }

    /* 5. DeleteSynchronizationBarrier concurrent drain with BLOCK_ONLY sleepers */
    for (int rep = 0; rep < 20; rep++) {
        SYNCHRONIZATION_BARRIER db;
        CHECK(InitializeSynchronizationBarrier(&db, 4, 0));
        struct bar_del_ctx dctx = { &db, 0, 0 };
        HANDLE bw[3];
        for (int i = 0; i < 3; i++) bw[i] = thread(bar_delete_worker, &dctx);
        while (InterlockedCompareExchange(&dctx.ready, 0, 0) < 3) Sleep(0);
        BOOL main_last = EnterSynchronizationBarrier(&db, SYNCHRONIZATION_BARRIER_FLAGS_BLOCK_ONLY);
        CHECK(DeleteSynchronizationBarrier(&db));
        for (int i = 0; i < 3; i++) join(bw[i]);
        CHECK(dctx.trues + (main_last ? 1 : 0) == 1);
    }
}

/* Topic 365: sub-ms 100 ns precision in NtDelayExecution(TRUE) / NtWaitForSingleObject,
 * leaf invariant-TSC QPC monotonicity across kuser 1 ms resyncs, CS default spin parity,
 * >64-waiter WakeByAddressAll FIFO batch fairness, and bounded deadline under wake churn. */
struct woa_batch_ctx {
    volatile LONG word;
    volatile LONG ready;
    volatile LONG first_wake;
};
struct woa_batch_arg {
    struct woa_batch_ctx *c;
    int rewait;
};
static DWORD WINAPI woa_batch_waiter(void *p)
{
    struct woa_batch_arg *a = (struct woa_batch_arg *)p;
    struct woa_batch_ctx *c = a->c;
    LONG zero = 0;
    InterlockedIncrement(&c->ready);
    if (!WaitOnAddress(&c->word, &zero, sizeof zero, 5000)) return 1;
    InterlockedIncrement(&c->first_wake);
    if (a->rewait && InterlockedCompareExchange(&c->word, 0, 0) == 0)
        WaitOnAddress(&c->word, &zero, sizeof zero, 5000);
    return 0;
}
struct apc_spam_ctx {
    HANDLE target;
    volatile LONG stop;
};
static DWORD WINAPI apc_spam_worker(void *p)
{
    struct apc_spam_ctx *c = (struct apc_spam_ctx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        QueueUserAPC(woa_noop_apc, c->target, 0);
        SwitchToThread();
    }
    return 0;
}
static void test_topic365_pacing_qpc_locks(void)
{
    /* 1. Sub-ms precision: 30 x 150 us waits (4.5 ms nominal) must NOT round up to >= 30 ms */
    {
        NTSTATUS_ (WINAPI *pDelay)(BOOLEAN, const LARGE_INTEGER *) = nt("NtDelayExecution");
        NTSTATUS_ (WINAPI *pWait1)(HANDLE, BOOLEAN, const LARGE_INTEGER *) = nt("NtWaitForSingleObject");
        CHECK(pDelay != NULL && pWait1 != NULL);
        if (pDelay && pWait1) {
            LARGE_INTEGER f, t0, t1, rel;
            QueryPerformanceFrequency(&f);
            rel.QuadPart = -1500;   /* 150 us */
            int ok_delay = 0, ok_wait = 0;
            for (int attempt = 0; attempt < 3 && !ok_delay; attempt++) {
                QueryPerformanceCounter(&t0);
                for (int i = 0; i < 30; i++) CHECK(pDelay(TRUE, &rel) == 0);
                QueryPerformanceCounter(&t1);
                LONGLONG us = (t1.QuadPart - t0.QuadPart) * 1000000 / f.QuadPart;
                if (us >= 4000 && us < 25000) ok_delay = 1;
            }
            CHECK(ok_delay);

            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL);
            for (int attempt = 0; attempt < 3 && !ok_wait; attempt++) {
                QueryPerformanceCounter(&t0);
                for (int i = 0; i < 30; i++) CHECK(pWait1(ev, FALSE, &rel) == 0x102 /* STATUS_TIMEOUT */);
                QueryPerformanceCounter(&t1);
                LONGLONG us = (t1.QuadPart - t0.QuadPart) * 1000000 / f.QuadPart;
                if (us >= 4000 && us < 25000) ok_wait = 1;
            }
            CHECK(ok_wait);
            CloseHandle(ev);
        }
    }

    /* 2. Leaf invariant-TSC QPC / NtQueryPerformanceCounter / GetTickCount64 monotonicity across resyncs */
    {
        NTSTATUS_ (WINAPI *pNtQpc)(LARGE_INTEGER *, LARGE_INTEGER *) = nt("NtQueryPerformanceCounter");
        CHECK(pNtQpc != NULL);
        Sleep(15);   /* allow kuser 1 ms updater to calibrate and activate TSC fast path */
        LARGE_INTEGER f = { 0 }, prev = { 0 }, cur = { 0 }, ntq = { 0 }, ntf = { 0 };
        CHECK(QueryPerformanceFrequency(&f) && f.QuadPart == 10000000);
        CHECK(QueryPerformanceCounter(&prev));
        ULONGLONG tprev = GetTickCount64();
        int qpc_back = 0, tick_back = 0;
        for (int i = 0; i < 10000; i++) {
            QueryPerformanceCounter(&cur);
            if (cur.QuadPart < prev.QuadPart) qpc_back++;
            prev = cur;
            if ((i & 63) == 0 && pNtQpc) {
                CHECK(pNtQpc(&ntq, &ntf) == 0 && ntf.QuadPart == 10000000);
                if (ntq.QuadPart < prev.QuadPart) qpc_back++;
                prev = ntq;
                ULONGLONG tcur = GetTickCount64();
                if (tcur < tprev) tick_back++;
                tprev = tcur;
            }
            if ((i & 2047) == 2047) Sleep(2);   /* cross multiple 1 ms kuser seqlock resyncs */
        }
        CHECK(qpc_back == 0 && tick_back == 0);
    }

    /* 3. InitializeCriticalSectionAndSpinCount(cs, 0) defaults to Win11 26100 spin count (0x020007D0: 2000 | DYNAMIC_SPIN; sweep121_win26100_{x64,x86}.tsv S121-LC-40) */
    {
        CRITICAL_SECTION cs;
        CHECK(InitializeCriticalSectionAndSpinCount(&cs, 0));
        CHECK(cs.SpinCount == 0x020007D0u);
        EnterCriticalSection(&cs);
        LeaveCriticalSection(&cs);
        DeleteCriticalSection(&cs);
    }

    /* 4. >64 waiters WakeByAddressAll must wake all pre-existing waiters even if woken threads re-enqueue */
    {
        enum { N = 70 };
        struct woa_batch_ctx bctx;
        memset(&bctx, 0, sizeof bctx);
        struct woa_batch_arg args[N];
        HANDLE th[N];
        for (int i = 0; i < N; i++) {
            args[i].c = &bctx;
            args[i].rewait = (i < 10);
            th[i] = thread(woa_batch_waiter, &args[i]);
        }
        for (int i = 0; i < 1000 && InterlockedCompareExchange(&bctx.ready, 0, 0) < N; i++) Sleep(1);
        Sleep(50);   /* let all 70 enter the bucket queue */
        WakeByAddressAll((void *)&bctx.word);
        for (int i = 0; i < 1000 && InterlockedCompareExchange(&bctx.first_wake, 0, 0) < N; i++) Sleep(1);
        CHECK(InterlockedCompareExchange(&bctx.first_wake, 0, 0) == N);
        InterlockedExchange(&bctx.word, 1);
        WakeByAddressAll((void *)&bctx.word);
        for (int i = 0; i < N; i++) join(th[i]);
    }

    /* 5. Timed waits must not stall past deadline under continuous wake_seq/APC churn */
    {
        HANDLE self_dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
        if (self_dup) {
            struct apc_spam_ctx sctx = { self_dup, 0 };
            HANDLE spammer = thread(apc_spam_worker, &sctx);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            volatile LONG w = 0;
            LONG zero = 0;
            CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
            SRWLOCK srw = SRWLOCK_INIT;
            DWORD t0 = GetTickCount();
            CHECK(WaitForSingleObject(ev, 40) == WAIT_TIMEOUT);
            DWORD dt1 = GetTickCount() - t0;
            t0 = GetTickCount();
            CHECK(!WaitOnAddress(&w, &zero, sizeof zero, 40) && GetLastError() == ERROR_TIMEOUT);
            DWORD dt2 = GetTickCount() - t0;
            AcquireSRWLockExclusive(&srw);
            t0 = GetTickCount();
            CHECK(!SleepConditionVariableSRW(&cv, &srw, 40, 0) && GetLastError() == ERROR_TIMEOUT);
            DWORD dt3 = GetTickCount() - t0;
            ReleaseSRWLockExclusive(&srw);
            InterlockedExchange(&sctx.stop, 1);
            join(spammer);
            while (SleepEx(0, TRUE) == WAIT_IO_COMPLETION) {}
            CloseHandle(ev);
            CloseHandle(self_dup);
            CHECK(dt1 >= 30 && dt1 < 300);
            CHECK(dt2 >= 30 && dt2 < 300);
            CHECK(dt3 >= 30 && dt3 < 300);
        }
    }
}

/* Topic 373: B2 SYNCHRONIZE enforcement, B5/B6 sync & mapping access tracking/dup_access,
 * A9/C2 DuplicateHandle dst probe & token pseudo-handles -4/-5/-6, C6 NtSignalAndWaitForSingleObject,
 * and H5 FLS cold-block + fast-path correctness. */
static volatile LONG fls373_cb_count;
static void WINAPI fls373_cb(void *v) { if (v == (void *)(ULONG_PTR)0x1234) InterlockedIncrement(&fls373_cb_count); }
static DWORD WINAPI fls373_worker(void *arg)
{
    DWORD idx = (DWORD)(ULONG_PTR)arg;
    if (!FlsSetValue(idx, (void *)(ULONG_PTR)0x5678)) return 1;
    if (FlsGetValue(idx) != (void *)(ULONG_PTR)0x5678) return 2;
    for (int i = 0; i < 100; i++) {
        if (!FlsSetValue(idx, (void *)(ULONG_PTR)0x1234)) return 3;
        if (FlsGetValue(idx) != (void *)(ULONG_PTR)0x1234) return 4;
    }
    return 0;
}
static void test_topic373_parity_and_fls(void)
{
    typedef LONG (WINAPI *nqo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *nwfso_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
    typedef LONG (WINAPI *nsaw_t)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);
    typedef LONG (WINAPI *nevop_t)(HANDLE, LONG *);
    typedef LONG (WINAPI *nev1_t)(HANDLE);
    typedef LONG (WINAPI *nrs_t)(HANDLE, LONG, LONG *);
    typedef LONG (WINAPI *nst_t)(HANDLE, const LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
    typedef LONG (WINAPI *nct_t)(HANDLE, BOOLEAN *);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nqo_t pNtQueryObject = (nqo_t)GetProcAddress(nt, "NtQueryObject");
    nwfso_t pNtWaitForSingleObject = (nwfso_t)GetProcAddress(nt, "NtWaitForSingleObject");
    nsaw_t pNtSignalAndWaitForSingleObject = (nsaw_t)GetProcAddress(nt, "NtSignalAndWaitForSingleObject");
    nevop_t pNtSetEvent = (nevop_t)GetProcAddress(nt, "NtSetEvent");
    nevop_t pNtResetEvent = (nevop_t)GetProcAddress(nt, "NtResetEvent");
    nevop_t pNtPulseEvent = (nevop_t)GetProcAddress(nt, "NtPulseEvent");
    nev1_t pNtClearEvent = (nev1_t)GetProcAddress(nt, "NtClearEvent");
    nev1_t pNtSetEventBoostPriority = (nev1_t)GetProcAddress(nt, "NtSetEventBoostPriority");
    nrs_t pNtReleaseSemaphore = (nrs_t)GetProcAddress(nt, "NtReleaseSemaphore");
    nst_t pNtSetTimer = (nst_t)GetProcAddress(nt, "NtSetTimer");
    nct_t pNtCancelTimer = (nct_t)GetProcAddress(nt, "NtCancelTimer");
    CHECK(pNtQueryObject && pNtWaitForSingleObject && pNtSignalAndWaitForSingleObject &&
          pNtSetEvent && pNtResetEvent && pNtPulseEvent && pNtClearEvent && pNtSetEventBoostPriority &&
          pNtReleaseSemaphore && pNtSetTimer && pNtCancelTimer);
    if (!pNtQueryObject || !pNtWaitForSingleObject || !pNtSignalAndWaitForSingleObject ||
        !pNtSetEvent || !pNtResetEvent || !pNtPulseEvent || !pNtClearEvent || !pNtSetEventBoostPriority ||
        !pNtReleaseSemaphore || !pNtSetTimer || !pNtCancelTimer) return;

    const LONG ST_DENIED = (LONG)0xC0000022;
    const LONG ST_TYPE_MISMATCH = (LONG)0xC0000024;
    LARGE_INTEGER zero; zero.QuadPart = 0;

    /* 1. B2: Wait on Process and Thread handles opened WITHOUT SYNCHRONIZE must fail with ACCESS_DENIED */
    HANDLE pq = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE ps = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    CHECK(pq && ps);
    if (pq && ps) {
        SetLastError(0xdeadbeef);
        CHECK(WaitForSingleObject(pq, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef);
        CHECK(WaitForMultipleObjects(1, &pq, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(pNtWaitForSingleObject(pq, FALSE, &zero) == ST_DENIED);
        CHECK(WaitForSingleObject(ps, 0) == WAIT_TIMEOUT);
        CHECK(pNtWaitForSingleObject(ps, FALSE, &zero) == 0x102 /* STATUS_TIMEOUT */);
    }
    if (pq) CloseHandle(pq);
    if (ps) CloseHandle(ps);

    HANDLE tq = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());
    HANDLE ts = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
    CHECK(tq && ts);
    if (tq && ts) {
        SetLastError(0xdeadbeef);
        CHECK(WaitForSingleObject(tq, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef);
        CHECK(WaitForMultipleObjects(1, &tq, FALSE, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(pNtWaitForSingleObject(tq, FALSE, &zero) == ST_DENIED);
        CHECK(WaitForSingleObject(ts, 0) == WAIT_TIMEOUT);
    }
    if (tq) CloseHandle(tq);
    if (ts) CloseHandle(ts);

    /* 2. B5: Event/Mutex/Semaphore/Timer access tracking & enforcement */
    char ename[64], mname[64], sname[64], tname[64];
    DWORD pid = GetCurrentProcessId();
    snprintf(ename, sizeof ename, "tt373_ev_%lu", (unsigned long)pid);
    snprintf(mname, sizeof mname, "tt373_mx_%lu", (unsigned long)pid);
    snprintf(sname, sizeof sname, "tt373_sm_%lu", (unsigned long)pid);
    snprintf(tname, sizeof tname, "tt373_tm_%lu", (unsigned long)pid);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ename);
    HANDLE ev_sync = OpenEventA(SYNCHRONIZE, FALSE, ename);
    HANDLE ev_mod = OpenEventA(EVENT_MODIFY_STATE, FALSE, ename);
    HANDLE ev_none = CreateEventExA(NULL, NULL, 0, 0);
    CHECK(ev && ev_sync && ev_mod && ev_none);
    if (ev && ev_sync && ev_mod && ev_none) {
        ULONG ob[14] = { 0 }, ol = 0;
        CHECK(pNtQueryObject(ev_sync, 0, ob, sizeof ob, &ol) == 0 && ob[1] == SYNCHRONIZE);
        CHECK(pNtQueryObject(ev_mod, 0, ob, sizeof ob, &ol) == 0 && ob[1] == EVENT_MODIFY_STATE);
        CHECK(pNtQueryObject(ev_none, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0);
        SetLastError(0xdeadbeef); CHECK(!SetEvent(ev_sync) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(!ResetEvent(ev_sync) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(!PulseEvent(ev_sync) && GetLastError() == ERROR_ACCESS_DENIED);
        /* M2 (Topic 373 review): NT event modify ops also enforce EVENT_MODIFY_STATE */
        CHECK(pNtSetEvent(ev_sync, NULL) == ST_DENIED);
        CHECK(pNtResetEvent(ev_sync, NULL) == ST_DENIED);
        CHECK(pNtPulseEvent(ev_sync, NULL) == ST_DENIED);
        CHECK(pNtClearEvent(ev_sync) == ST_DENIED);
        CHECK(pNtSetEventBoostPriority(ev_sync) == ST_DENIED);
        CHECK(SetEvent(ev_mod));
        CHECK(WaitForSingleObject(ev_sync, 0) == WAIT_OBJECT_0);
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(ev_mod, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(pNtWaitForSingleObject(ev_mod, FALSE, &zero) == ST_DENIED);
        SetLastError(0xdeadbeef); CHECK(!SetEvent(ev_none) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(ev_none, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
    }
    if (ev_none) CloseHandle(ev_none);
    if (ev_mod) CloseHandle(ev_mod);
    if (ev_sync) CloseHandle(ev_sync);

    HANDLE sm = CreateSemaphoreA(NULL, 0, 4, sname);
    HANDLE sm_sync = OpenSemaphoreA(SYNCHRONIZE, FALSE, sname);
    HANDLE sm_mod = OpenSemaphoreA(SEMAPHORE_MODIFY_STATE, FALSE, sname);
    CHECK(sm && sm_sync && sm_mod);
    if (sm && sm_sync && sm_mod) {
        SetLastError(0xdeadbeef); CHECK(!ReleaseSemaphore(sm_sync, 1, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        /* M2 (Topic 373 review): NtReleaseSemaphore propagates STATUS_ACCESS_DENIED */
        CHECK(pNtReleaseSemaphore(sm_sync, 1, NULL) == ST_DENIED);
        CHECK(ReleaseSemaphore(sm_mod, 1, NULL));
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(sm_mod, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(WaitForSingleObject(sm_sync, 0) == WAIT_OBJECT_0);
    }
    if (sm_mod) CloseHandle(sm_mod);
    if (sm_sync) CloseHandle(sm_sync);
    if (sm) CloseHandle(sm);

    HANDLE mx = CreateMutexA(NULL, FALSE, mname);
    HANDLE mx_sync = OpenMutexA(SYNCHRONIZE, FALSE, mname);
    HANDLE mx_rc = OpenMutexA(READ_CONTROL, FALSE, mname);
    CHECK(mx && mx_sync && mx_rc);
    if (mx && mx_sync && mx_rc) {
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(mx_rc, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(WaitForSingleObject(mx_sync, 0) == WAIT_OBJECT_0);
        CHECK(ReleaseMutex(mx_sync));   /* Windows ReleaseMutex checks ownership, not MUTANT_QUERY_STATE */
    }
    if (mx_rc) CloseHandle(mx_rc);
    if (mx_sync) CloseHandle(mx_sync);
    if (mx) CloseHandle(mx);

    HANDLE tm = CreateWaitableTimerA(NULL, TRUE, tname);
    HANDLE tm_sync = OpenWaitableTimerA(SYNCHRONIZE, FALSE, tname);
    HANDLE tm_mod = OpenWaitableTimerA(TIMER_MODIFY_STATE, FALSE, tname);
    CHECK(tm && tm_sync && tm_mod);
    if (tm && tm_sync && tm_mod) {
        LARGE_INTEGER due; due.QuadPart = -10000000;
        SetLastError(0xdeadbeef); CHECK(!SetWaitableTimer(tm_sync, &due, 0, NULL, NULL, FALSE) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(!CancelWaitableTimer(tm_sync) && GetLastError() == ERROR_ACCESS_DENIED);
        /* M2 (Topic 373 review): NtSetTimer / NtCancelTimer propagate STATUS_ACCESS_DENIED */
        CHECK(pNtSetTimer(tm_sync, &due, NULL, NULL, FALSE, 0, NULL) == ST_DENIED);
        CHECK(pNtCancelTimer(tm_sync, NULL) == ST_DENIED);
        CHECK(SetWaitableTimer(tm_mod, &due, 0, NULL, NULL, FALSE));
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(tm_mod, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(WaitForSingleObject(tm_sync, 0) == WAIT_TIMEOUT);
        CHECK(CancelWaitableTimer(tm_mod));
    }
    if (tm_mod) CloseHandle(tm_mod);
    if (tm_sync) CloseHandle(tm_sync);
    if (tm) CloseHandle(tm);

    /* 3. B6: dup_access() preserves tracked rights on sync objects, IOCP, Job, and mapping with access=0 (rev-367) */
    if (ev) {
        HANDLE d_sync = NULL, d_zero = NULL, d_same = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &d_sync, SYNCHRONIZE, FALSE, 0));
        CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &d_zero, 0, FALSE, 0));
        CHECK(DuplicateHandle(GetCurrentProcess(), d_sync, GetCurrentProcess(), &d_same, 0, FALSE, DUPLICATE_SAME_ACCESS));
        ULONG ob[14] = { 0 }, ol = 0;
        CHECK(pNtQueryObject(d_sync, 0, ob, sizeof ob, &ol) == 0 && ob[1] == SYNCHRONIZE);
        CHECK(pNtQueryObject(d_zero, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0);
        CHECK(pNtQueryObject(d_same, 0, ob, sizeof ob, &ol) == 0 && ob[1] == SYNCHRONIZE);
        SetLastError(0xdeadbeef); CHECK(!SetEvent(d_same) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef); CHECK(WaitForSingleObject(d_zero, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        CloseHandle(d_same); CloseHandle(d_zero); CloseHandle(d_sync);
    }
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(sec != NULL);
    if (sec) {
        HANDLE sec_zero = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), sec, GetCurrentProcess(), &sec_zero, 0, FALSE, 0));
        ULONG ob[14] = { 0 }, ol = 0;
        CHECK(pNtQueryObject(sec_zero, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0);
        SetLastError(0xdeadbeef);
        CHECK(MapViewOfFile(sec_zero, FILE_MAP_READ, 0, 0, 0) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        CloseHandle(sec_zero);
        CloseHandle(sec);
    }
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE job = CreateJobObjectW(NULL, NULL);
    if (iocp && job) {
        HANDLE iocp_d = NULL, job_d = NULL, job_exec = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), iocp, GetCurrentProcess(), &iocp_d, SYNCHRONIZE, FALSE, 0));
        CHECK(DuplicateHandle(GetCurrentProcess(), job, GetCurrentProcess(), &job_d, JOB_OBJECT_QUERY, FALSE, 0));
        /* L1 (Topic 373 review): Job GENERIC_EXECUTE maps to STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE (0x00120000) */
        CHECK(DuplicateHandle(GetCurrentProcess(), job, GetCurrentProcess(), &job_exec, GENERIC_EXECUTE, FALSE, 0));
        ULONG ob[14] = { 0 }, ol = 0;
        CHECK(pNtQueryObject(iocp_d, 0, ob, sizeof ob, &ol) == 0 && ob[1] == SYNCHRONIZE);
        CHECK(pNtQueryObject(job_d, 0, ob, sizeof ob, &ol) == 0 && ob[1] == JOB_OBJECT_QUERY);
        CHECK(pNtQueryObject(job_exec, 0, ob, sizeof ob, &ol) == 0 && ob[1] == 0x00120000u);
        SetLastError(0xdeadbeef);
        CHECK(WaitForSingleObject(job_d, 0) == WAIT_FAILED && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(WaitForSingleObject(job_exec, 0) != WAIT_FAILED);
        CloseHandle(job_exec); CloseHandle(iocp_d); CloseHandle(job_d);
    }
    if (iocp) CloseHandle(iocp);
    if (job) CloseHandle(job);

    /* 4. A9 & C2: DuplicateHandle dst probe + token pseudo-handles (-4/-5/-6) */
    if (ev) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL);
        if (ro) {
            SetLastError(0xdeadbeef);
            CHECK(!DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), (HANDLE *)ro, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
                  GetLastError() == ERROR_NOACCESS);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        SetLastError(0xdeadbeef);
        CHECK(!DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), (HANDLE *)(ULONG_PTR)0x1000, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
              GetLastError() == ERROR_NOACCESS);
    }
    {
        /* Win 10.0.26100 ObDuplicateObject rejects token pseudo-handles (-4/-5/-6) with ERROR_INVALID_HANDLE, even while impersonating */
        static const LONG_PTR ptoks[] = { -4, -5, -6 };
        for (int imp = 0; imp < 2; imp++) {
            if (imp && !ImpersonateSelf(SecurityImpersonation)) break;
            for (size_t i = 0; i < sizeof(ptoks) / sizeof(ptoks[0]); i++) {
                HANDLE dt = (HANDLE)(ULONG_PTR)0x1234;
                SetLastError(0xdeadbeef);
                CHECK(!DuplicateHandle(GetCurrentProcess(), (HANDLE)ptoks[i], GetCurrentProcess(), &dt, TOKEN_QUERY, FALSE, 0) &&
                      GetLastError() == ERROR_INVALID_HANDLE && dt == NULL);
            }
            if (imp) RevertToSelf();
        }
        HANDLE dt = NULL;
        SetLastError(0xdeadbeef);
        CHECK(!DuplicateHandle(GetCurrentProcess(), (HANDLE)(LONG_PTR)-3, GetCurrentProcess(), &dt, 0, FALSE, DUPLICATE_SAME_ACCESS) &&
              GetLastError() == ERROR_INVALID_HANDLE);
    }

    /* 5. C6: NtSignalAndWaitForSingleObject pseudo-handles, type mismatch, and -1 wait */
    if (ev) {
        ResetEvent(ev);
        HANDLE ev2 = CreateEventW(NULL, TRUE, TRUE, NULL);
        HANDLE tm2 = CreateWaitableTimerW(NULL, TRUE, NULL);
        CHECK(pNtSignalAndWaitForSingleObject((HANDLE)(LONG_PTR)-1, ev2, FALSE, &zero) == ST_TYPE_MISMATCH);
        CHECK(pNtSignalAndWaitForSingleObject((HANDLE)(LONG_PTR)-2, ev2, FALSE, &zero) == ST_TYPE_MISMATCH);
        CHECK(pNtSignalAndWaitForSingleObject((HANDLE)(LONG_PTR)-4, ev2, FALSE, &zero) == ST_TYPE_MISMATCH);
        CHECK(pNtSignalAndWaitForSingleObject((HANDLE)(LONG_PTR)-5, ev2, FALSE, &zero) == ST_TYPE_MISMATCH);
        CHECK(pNtSignalAndWaitForSingleObject((HANDLE)(LONG_PTR)-6, ev2, FALSE, &zero) == ST_TYPE_MISMATCH);
        CHECK(pNtSignalAndWaitForSingleObject(tm2, ev2, FALSE, &zero) == ST_TYPE_MISMATCH);
        CHECK(pNtSignalAndWaitForSingleObject(ev, (HANDLE)(LONG_PTR)-4, FALSE, &zero) == ST_TYPE_MISMATCH);
        CHECK(pNtSignalAndWaitForSingleObject(ev, (HANDLE)(LONG_PTR)-5, FALSE, &zero) == ST_TYPE_MISMATCH);
        CHECK(pNtSignalAndWaitForSingleObject(ev, (HANDLE)(LONG_PTR)-6, FALSE, &zero) == ST_TYPE_MISMATCH);
        /* Wait on -1 (current process): signals ev, then times out */
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
        CHECK(pNtSignalAndWaitForSingleObject(ev, (HANDLE)(LONG_PTR)-1, FALSE, &zero) == 0x102 /* STATUS_TIMEOUT */);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
        /* Signal without EVENT_MODIFY_STATE -> STATUS_ACCESS_DENIED */
        HANDLE ev_ro = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev_ro, SYNCHRONIZE, FALSE, 0));
        CHECK(pNtSignalAndWaitForSingleObject(ev_ro, ev2, FALSE, &zero) == ST_DENIED);
        CloseHandle(ev_ro);
        CloseHandle(tm2);
        CloseHandle(ev2);
    }
    if (ev) CloseHandle(ev);

    /* 6. H5: FLS cold block alloc on fresh thread + fast path + invalid index */
    fls373_cb_count = 0;
    DWORD idx = FlsAlloc(fls373_cb);
    CHECK(idx != FLS_OUT_OF_INDEXES);
    if (idx != FLS_OUT_OF_INDEXES) {
        HANDLE w = thread(fls373_worker, (void *)(ULONG_PTR)idx);
        DWORD ec = 99;
        join(w);
        /* Re-run with explicit exit code check */
        HANDLE w2 = CreateThread(NULL, 0, fls373_worker, (void *)(ULONG_PTR)idx, 0, NULL);
        CHECK(w2 && WaitForSingleObject(w2, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(w2, &ec) && ec == 0);
        if (w2) CloseHandle(w2);
        CHECK(fls373_cb_count == 2);
        SetLastError(0xdeadbeef); CHECK(!FlsSetValue(0, (void *)1) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!FlsSetValue(4096, (void *)1) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(FlsFree(idx));
    }
}

/* QueryPerformanceCounter is one clock for all threads: a value another thread read before is never above what
 * this one reads after. Bug: the 1 ms rate re-anchor started the new rate at a TSC sampled before it published, so a
 * slower rate gave a later reader less than an earlier reader on another thread got. */
static volatile LONG64 xq_last;
static volatile LONG xq_stop, xq_back;
static DWORD WINAPI xq_worker(void *arg)
{
    (void)arg;
    while (!xq_stop) {
        LONG64 g = InterlockedCompareExchange64(&xq_last, 0, 0);
        LARGE_INTEGER v;
        QueryPerformanceCounter(&v);
        if (v.QuadPart < g) InterlockedIncrement(&xq_back);
        while (g < v.QuadPart) {
            LONG64 o = InterlockedCompareExchange64(&xq_last, v.QuadPart, g);
            if (o == g) break;
            g = o;
        }
    }
    return 0;
}
/* FlushProcessWriteBuffers as the heavy side of an asymmetric Dekker: the light thread stores and loads with no
 * fence, the heavy one stores, flushes, loads; both loading 0 means a store stayed in a store buffer. Bug: it sent
 * membarrier's GLOBAL_EXPEDITED, which reaches no thread of an unregistered process (a local fence only). */
static volatile LONG fw_round, fw_done, fw_x, fw_y, fw_r1, fw_stop;
static DWORD WINAPI fw_light(void *arg)
{
    (void)arg;
    for (LONG r = 1;; r++) {
        while (fw_round < r && !fw_stop) YieldProcessor();
        if (fw_stop) return 0;
        for (LONG d = (r * 7) & 255; d; d--) YieldProcessor();   /* meet the heavy side at varying points */
        fw_x = 1;
        __asm__ volatile("" ::: "memory");   /* compiler order only, no fence */
        fw_r1 = fw_y;
        InterlockedIncrement(&fw_done);
    }
}
static void test_qpc_cross_thread_and_flush(void)
{
    HANDLE th[4];
    Sleep(15);   /* the TSC fast path is calibrated */
    for (int i = 0; i < 4; i++) th[i] = thread(xq_worker, NULL);
    Sleep(300);   /* some 300 re-anchors */
    InterlockedExchange(&xq_stop, 1);
    for (int i = 0; i < 4; i++) join(th[i]);
    CHECK(xq_back == 0);

    int both_zero = 0;
    HANDLE l = thread(fw_light, NULL);
    for (LONG r = 1; r <= 20000; r++) {
        fw_x = fw_y = 0;
        InterlockedExchange(&fw_round, r);
        fw_y = 1;
        FlushProcessWriteBuffers();
        LONG r2 = fw_x;
        while (fw_done < r) YieldProcessor();
        if (!fw_r1 && !r2) both_zero++;
    }
    InterlockedExchange(&fw_stop, 1);
    join(l);
    CHECK(both_zero == 0);
}

static int stress_reps = 1;
static void stress(void)
{
    for (int i = 0; i < stress_reps; i++) {
        stress_wait_all();
        stress_handoff();
        stress_abandon();
        stress_signal_and_wait();
        stress_thread_objects();
        stress_condvars();
    }
}
int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "objtrace")) return objtrace();
    if (argc > 2 && !strcmp(argv[1], "svcns")) return svcns_child(argv[2]);
    if (argc > 3 && !strcmp(argv[1], "svcgc")) return svcgc_child(argv[2], atoi(argv[3]));
    if (argc > 1) stress_reps = atoi(argv[1]);
    static const struct part side[] = { PART(test_events), PART(test_semaphores), PART(test_wait_single),
                                        PART(test_name_ends_with_last_handle), PART(test_timers), PART(test_timer_far_due),
                                        PART(test_timer_clock_set), PART(test_condvars),
                                        PART(test_wait_on_address_fifo_and_stress), PART(stress) };
    if (!parts(side, 10, &fails)) { if (!fails) printf("SYNC OK\n"); return fails; }
    test_mutexes();
    test_wait_multiple();
    test_wait_all_dup_semaphore();
    test_wait_all_close_race();
    test_terminated_waiter();
    test_terminated_nested_waiter();
    test_signal_and_wait();
    test_apcs();
    test_timer_precision();
    test_condvar_fifo_and_barrier_stress();
    test_topic365_pacing_qpc_locks();
    test_qpc_cross_thread_and_flush();
    test_topic373_parity_and_fls();
    test_srw_fairness();
    test_init_once();
    test_rtl_sync();
    test_named_namespaces();
    test_service_namespace(argv[0]);
    printf("%s\n", fails ? "SYNC FAIL" : "SYNC OK");
    return fails ? 1 : 0;
}
