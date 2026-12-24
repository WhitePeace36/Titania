/* Regression tests for B16-PIPES-IOCP-SYNC:
 *   scale5 : SCALE-5 (IOCP NumberOfConcurrentThreads DI-1..DI-6) + SUSW-2 (IOCP suspended waiter)
 *   pcp6   : PCP-6 (cross-process ImpersonateNamedPipeClient restricted/low-IL/SQOS/dynamic token)
 *   pib3   : PIB-3 (cross-process byte-pipe multi-writer serialization, cancel/TerminateThread/kill cleanup)
 *   misc   : PIP-2 (CloseHandle waits for sync ReadDirectoryChangesW), URR-5 (FIFO pipe reads w/o io_uring),
 *            PRACE-2 (concurrent ReadFile into shared CoW page)
 *   bench  : byte-pipe cross-process throughput measurement (32K/50K/64K/256K) vs golden (PCR2-3)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static void spin_ms(DWORD ms)
{
    ULONGLONG end = GetTickCount64() + ms;
    volatile unsigned x = 0;
    while (GetTickCount64() < end) {
        for (int i = 0; i < 1000; i++) x += (unsigned)i;
    }
}

/* ================================================================ SCALE-5 + SUSW-2 (IOCP) */

struct s5_ctx {
    HANDLE port;
    HANDLE go_ev;
    HANDLE block_ev;
    HANDLE exit_ev;
    HANDLE other_port;
    HANDLE got_ev;
    CRITICAL_SECTION *cs;
    volatile LONG active;
    volatile LONG max_active;
    volatile LONG done;
    volatile LONG saw77;
    volatile LONG mode;   /* 0=compute 25ms, 1=block_ev, 2=sleep, 3=cs, 4=other_port, 5=wait_go, 6=self_poll0, 7=block_then_sleep */
    DWORD hold_ms;
    ULONGLONG t_got;
};

static DWORD WINAPI s5_worker(void *arg)
{
    struct s5_ctx *c = (struct s5_ctx *)arg;
    for (;;) {
        DWORD n = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        if (!GetQueuedCompletionStatus(c->port, &n, &key, &ov, 5000)) break;
        if (key == 0xDEAD) break;
        LONG a = InterlockedIncrement(&c->active);
        for (;;) {
            LONG m = c->max_active;
            if (a <= m || InterlockedCompareExchange(&c->max_active, a, m) == m) break;
        }
        LONG mode = c->mode;
        if (mode == 0) {
            spin_ms(c->hold_ms);
        } else if (mode == 1) {
            if (key == 1) {
                SetEvent(c->got_ev);
                WaitForSingleObject(c->block_ev, 5000);
            } else {
                c->t_got = GetTickCount64();
                SetEvent(c->go_ev);
            }
        } else if (mode == 2) {
            if (key == 1) {
                SetEvent(c->got_ev);
                Sleep(80);
            } else {
                c->t_got = GetTickCount64();
                SetEvent(c->go_ev);
            }
        } else if (mode == 3) {
            if (key == 1) {
                SetEvent(c->got_ev);
                EnterCriticalSection(c->cs);
                LeaveCriticalSection(c->cs);
            } else {
                c->t_got = GetTickCount64();
                SetEvent(c->go_ev);
            }
        } else if (mode == 4) {
            if (key == 1) {
                DWORD n2 = 0; ULONG_PTR k2 = 0; OVERLAPPED *o2 = NULL;
                GetQueuedCompletionStatus(c->other_port, &n2, &k2, &o2, 0);
                /* keep computing until worker 2 signals go_ev! */
                ULONGLONG lim = GetTickCount64() + 1500;
                while (WaitForSingleObject(c->go_ev, 0) != WAIT_OBJECT_0 && GetTickCount64() < lim)
                    spin_ms(2);
            } else {
                SetEvent(c->go_ev);
            }
        } else if (mode == 5) {
            if (key == 77) { InterlockedExchange(&c->saw77, 1); }
            else {
                SetEvent(c->got_ev);
                ULONGLONG lim = GetTickCount64() + 1500;
                while (WaitForSingleObject(c->block_ev, 0) != WAIT_OBJECT_0 && GetTickCount64() < lim)
                    spin_ms(2);
            }
        } else if (mode == 6) {
            if (key == 1) {
                SetEvent(c->got_ev);
                DWORD n2 = 0; ULONG_PTR k2 = 0; OVERLAPPED *o2 = NULL;
                GetQueuedCompletionStatus(c->port, &n2, &k2, &o2, 0);
                spin_ms(60);
            } else {
                spin_ms(20);
            }
        } else if (mode == 7) {
            if (key == 1) {
                SetEvent(c->got_ev);
                ULONGLONG lim = GetTickCount64() + 1500;
                while (WaitForSingleObject(c->block_ev, 0) != WAIT_OBJECT_0 && GetTickCount64() < lim)
                    spin_ms(2);
                WaitForSingleObject(c->exit_ev, 5000);
            } else if (key == 88) {
                InterlockedExchange(&c->saw77, 1);
                SetEvent(c->go_ev);
            }
        }
        InterlockedDecrement(&c->active);
        InterlockedIncrement(&c->done);
    }
    return 0;
}

struct sus_ctx {
    HANDLE port;
    HANDLE ready;
    HANDLE got_ev;
    volatile LONG got_key;
    volatile LONG done;
};

static DWORD WINAPI sus_waiter(void *arg)
{
    struct sus_ctx *c = (struct sus_ctx *)arg;
    SetEvent(c->ready);
    DWORD n = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
    if (GetQueuedCompletionStatus(c->port, &n, &key, &ov, 5000)) {
        InterlockedExchange(&c->got_key, (LONG)key);
        SetEvent(c->got_ev);
    }
    InterlockedExchange(&c->done, 1);
    return 0;
}

static DWORD WINAPI s5_timeout_looker(void *arg)
{
    HANDLE *p = (HANDLE *)arg;
    SetEvent(p[1]);
    DWORD n = 0; ULONG_PTR k = 0; OVERLAPPED *ov = NULL;
    GetQueuedCompletionStatus(p[0], &n, &k, &ov, 35);
    SetEvent(p[2]);
    WaitForSingleObject(p[3], 5000);
    return 0;
}

static int s5_shared_child(const char *hstr)
{
    HANDLE port = (HANDLE)(ULONG_PTR)_strtoui64(hstr, NULL, 16);
    Sleep(30);
    PostQueuedCompletionStatus(port, 0, 10, NULL);
    PostQueuedCompletionStatus(port, 0, 20, NULL);
    return 0;
}

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA_;
typedef LONG (WINAPI *pNtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);

static void test_scale5(void)
{
    /* DI-1: limit 1 -> max 1 concurrent computing handler */
    {
        struct s5_ctx c = { 0 };
        c.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(c.port != NULL, "CreateIoCompletionPort(1): %lu", GetLastError());
        c.mode = 0; c.hold_ms = 25;
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
        Sleep(20);
        for (int i = 0; i < 6; i++) CHECK(PostQueuedCompletionStatus(c.port, 0, (ULONG_PTR)(i + 1), NULL), "post %d", i);
        ULONGLONG lim = GetTickCount64() + 3000;
        while (c.done < 6 && GetTickCount64() < lim) Sleep(5);
        CHECK(c.done == 6, "limit=1 done=%ld/6", c.done);
        CHECK(c.max_active == 1, "SCALE-5 limit=1 max_active=%ld (expected 1)", c.max_active);
        for (int i = 0; i < 4; i++) PostQueuedCompletionStatus(c.port, 0, 0xDEAD, NULL);
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CloseHandle(c.port);
    }

    /* DI-1: limit 2 -> max 2 concurrent computing handlers (if >= 2 CPUs) */
    {
        SYSTEM_INFO si; GetSystemInfo(&si);
        if (si.dwNumberOfProcessors >= 3) {
            struct s5_ctx c = { 0 };
            c.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 2);
            c.mode = 0; c.hold_ms = 35;
            HANDLE th[4];
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
            Sleep(20);
            for (int i = 0; i < 6; i++) PostQueuedCompletionStatus(c.port, 0, (ULONG_PTR)(i + 1), NULL);
            ULONGLONG lim = GetTickCount64() + 3000;
            while (c.done < 6 && GetTickCount64() < lim) Sleep(5);
            CHECK(c.done == 6, "limit=2 done=%ld/6", c.done);
            CHECK(c.max_active == 2, "SCALE-5 limit=2 max_active=%ld (expected 2)", c.max_active);
            for (int i = 0; i < 4; i++) PostQueuedCompletionStatus(c.port, 0, 0xDEAD, NULL);
            WaitForMultipleObjects(4, th, TRUE, 5000);
            for (int i = 0; i < 4; i++) CloseHandle(th[i]);
            CloseHandle(c.port);
        }
    }

    /* DI-2: blocked in WaitForSingleObject / Sleep / EnterCriticalSection hands over promptly */
    for (int m = 1; m <= 3; m++) {
        struct s5_ctx c = { 0 };
        CRITICAL_SECTION cs; InitializeCriticalSection(&cs);
        c.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        c.got_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.cs = &cs;
        c.mode = m;
        if (m == 3) EnterCriticalSection(&cs);
        HANDLE th[2];
        for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
        Sleep(15);
        PostQueuedCompletionStatus(c.port, 0, 1, NULL);
        CHECK(WaitForSingleObject(c.got_ev, 2000) == WAIT_OBJECT_0, "DI-2 mode %d worker1 start", m);
        Sleep(5);
        ULONGLONG t0 = GetTickCount64();
        PostQueuedCompletionStatus(c.port, 0, 2, NULL);
        DWORD w = WaitForSingleObject(c.go_ev, 1000);
        ULONGLONG dt = c.t_got >= t0 ? c.t_got - t0 : 0;
        CHECK(w == WAIT_OBJECT_0 && dt < 150, "DI-2 mode %d handover w=%lu dt=%llums", m, w, (unsigned long long)dt);
        if (m == 1) SetEvent(c.block_ev);
        if (m == 3) LeaveCriticalSection(&cs);
        for (int i = 0; i < 2; i++) PostQueuedCompletionStatus(c.port, 0, 0xDEAD, NULL);
        WaitForMultipleObjects(2, th, TRUE, 5000);
        for (int i = 0; i < 2; i++) CloseHandle(th[i]);
        CloseHandle(c.port); CloseHandle(c.got_ev); CloseHandle(c.block_ev); CloseHandle(c.go_ev);
        DeleteCriticalSection(&cs);
    }

    /* DI-3: GQCS on ANOTHER port with timeout 0 gives place away while still computing */
    {
        struct s5_ctx c = { 0 };
        c.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        c.other_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        c.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.mode = 4;
        HANDLE th[2];
        for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
        Sleep(15);
        PostQueuedCompletionStatus(c.port, 0, 1, NULL);
        PostQueuedCompletionStatus(c.port, 0, 2, NULL);
        CHECK(WaitForSingleObject(c.go_ev, 1000) == WAIT_OBJECT_0, "DI-3 other port handover");
        for (int i = 0; i < 2; i++) PostQueuedCompletionStatus(c.port, 0, 0xDEAD, NULL);
        WaitForMultipleObjects(2, th, TRUE, 5000);
        for (int i = 0; i < 2; i++) CloseHandle(th[i]);
        CloseHandle(c.port); CloseHandle(c.other_port); CloseHandle(c.go_ev);
    }

    /* DI-5: caller with timeout times out even though a packet is queued while limit is full */
    {
        struct s5_ctx c = { 0 };
        c.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        c.got_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.mode = 5;
        HANDLE t1 = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
        Sleep(15);
        PostQueuedCompletionStatus(c.port, 0, 1, NULL);
        CHECK(WaitForSingleObject(c.got_ev, 2000) == WAIT_OBJECT_0, "DI-5 worker1 active");
        PostQueuedCompletionStatus(c.port, 0, 77, NULL);
        DWORD n = 0; ULONG_PTR k = 0; OVERLAPPED *ov = NULL;
        BOOL ok = GetQueuedCompletionStatus(c.port, &n, &k, &ov, 25);
        DWORD err = GetLastError();
        CHECK(!ok && err == WAIT_TIMEOUT, "DI-5 expected timeout while full, got ok=%d err=%lu k=%lu", ok, err, (unsigned long)k);
        SetEvent(c.block_ev);
        PostQueuedCompletionStatus(c.port, 0, 0xDEAD, NULL);
        WaitForSingleObject(t1, 5000);
        CloseHandle(t1);
        /* The held packet (77) must be delivered once worker 1 is unblocked */
        BOOL saw77 = (c.saw77 != 0);
        while (!saw77 && GetQueuedCompletionStatus(c.port, &n, &k, &ov, 200))
            if (k == 77) saw77 = TRUE;
        CHECK(saw77, "DI-5 held packet 77 preserved after timeout");
        CloseHandle(c.port); CloseHandle(c.got_ev); CloseHandle(c.block_ev);
    }

    /* SUSW-2 / POR2-Q1: suspended waiter gets no packet; next waiter gets it */
    {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        struct sus_ctx w1 = { port, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
        struct sus_ctx w2 = { port, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
        HANDLE t1 = CreateThread(NULL, 0, sus_waiter, &w1, 0, NULL);
        WaitForSingleObject(w1.ready, 2000); Sleep(15);
        HANDLE t2 = CreateThread(NULL, 0, sus_waiter, &w2, 0, NULL);
        WaitForSingleObject(w2.ready, 2000); Sleep(15);
        /* t2 is LIFO head; suspend t2 -> packet MUST go to t1 */
        CHECK(SuspendThread(t2) != (DWORD)-1, "SuspendThread t2: %lu", GetLastError());
        Sleep(10);
        CHECK(PostQueuedCompletionStatus(port, 0, 111, NULL), "post 111");
        CHECK(WaitForSingleObject(w1.got_ev, 500) == WAIT_OBJECT_0 && w1.got_key == 111,
              "SUSW-2 two waiters: w1 got=%ld (expected 111)", w1.got_key);
        /* Now only t2 is waiting and still suspended -> packet stays in port for main poll(0) */
        CHECK(PostQueuedCompletionStatus(port, 0, 222, NULL), "post 222");
        DWORD n = 0; ULONG_PTR k = 0; OVERLAPPED *ov = NULL;
        CHECK(GetQueuedCompletionStatus(port, &n, &k, &ov, 0) && k == 222,
              "SUSW-2 alone suspended: main poll got k=%lu (expected 222)", (unsigned long)k);
        /* Post 333 while t2 is still suspended, then resume t2 -> t2 wakes and gets 333 */
        CHECK(PostQueuedCompletionStatus(port, 0, 333, NULL), "post 333");
        CHECK(ResumeThread(t2) != (DWORD)-1, "ResumeThread t2");
        CHECK(WaitForSingleObject(w2.got_ev, 1000) == WAIT_OBJECT_0 && w2.got_key == 333,
              "SUSW-2 resumed waiter got=%ld (expected 333)", w2.got_key);
        WaitForSingleObject(t1, 5000); WaitForSingleObject(t2, 5000);
        CloseHandle(t1); CloseHandle(t2);
        CloseHandle(w1.ready); CloseHandle(w1.got_ev);
        CloseHandle(w2.ready); CloseHandle(w2.got_ev);
        CloseHandle(port);
    }

    /* Review #5: named NtCreateIoCompletion(threads=1) enforces concurrency limit */
    {
        pNtCreateIoCompletion pCreate = (pNtCreateIoCompletion)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateIoCompletion");
        if (pCreate) {
            WCHAR nb[96];
            swprintf(nb, 96, L"\\BaseNamedObjects\\s5_named_%lu", GetCurrentProcessId());
            USTR_ us = { (USHORT)(wcslen(nb) * sizeof(WCHAR)), (USHORT)((wcslen(nb) + 1) * sizeof(WCHAR)), nb };
            OA_ oa = { sizeof oa, NULL, &us, 0x40, NULL, NULL };
            struct s5_ctx c = { 0 };
            LONG st = pCreate(&c.port, 0x1F0003, &oa, 1);
            CHECK(st == 0 && c.port != NULL, "named NtCreateIoCompletion st=%#lx", (unsigned long)st);
            if (st == 0 && c.port) {
                c.mode = 0; c.hold_ms = 25;
                HANDLE th[4];
                for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
                Sleep(20);
                for (int i = 0; i < 6; i++) PostQueuedCompletionStatus(c.port, 0, (ULONG_PTR)(i + 1), NULL);
                ULONGLONG lim = GetTickCount64() + 3000;
                while (c.done < 6 && GetTickCount64() < lim) Sleep(5);
                CHECK(c.done == 6 && c.max_active == 1, "named limit=1 done=%ld max_active=%ld (want 1)", c.done, c.max_active);
                for (int i = 0; i < 4; i++) PostQueuedCompletionStatus(c.port, 0, 0xDEAD, NULL);
                WaitForMultipleObjects(4, th, TRUE, 5000);
                for (int i = 0; i < 4; i++) CloseHandle(th[i]);
                CloseHandle(c.port);
            }
        }
    }

    /* Review #6: running member doing 0ms poll on same port stays running (limit=1) */
    {
        struct s5_ctx c = { 0 };
        c.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        c.got_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.mode = 6;
        HANDLE th[2];
        for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
        Sleep(15);
        PostQueuedCompletionStatus(c.port, 0, 1, NULL);
        CHECK(WaitForSingleObject(c.got_ev, 2000) == WAIT_OBJECT_0, "poll0 worker1 start");
        Sleep(15);
        PostQueuedCompletionStatus(c.port, 0, 2, NULL);
        ULONGLONG lim = GetTickCount64() + 3000;
        while (c.done < 2 && GetTickCount64() < lim) Sleep(5);
        CHECK(c.done == 2 && c.max_active == 1, "poll0 same-port max_active=%ld (want 1)", c.max_active);
        for (int i = 0; i < 2; i++) PostQueuedCompletionStatus(c.port, 0, 0xDEAD, NULL);
        WaitForMultipleObjects(2, th, TRUE, 5000);
        for (int i = 0; i < 2; i++) CloseHandle(th[i]);
        CloseHandle(c.port); CloseHandle(c.got_ev);
    }

    /* Review #2: sole looking waiter timing out hands looking role to idle waiter */
    {
        struct s5_ctx c = { 0 };
        c.port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        c.got_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.exit_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.mode = 7;
        HANDLE t1 = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
        Sleep(15);
        PostQueuedCompletionStatus(c.port, 0, 1, NULL);
        CHECK(WaitForSingleObject(c.got_ev, 2000) == WAIT_OBJECT_0, "handoff worker1 start");
        HANDLE t2 = CreateThread(NULL, 0, s5_worker, &c, 0, NULL);
        Sleep(20);
        HANDLE lready = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ldone = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE largs[4] = { c.port, lready, ldone, c.exit_ev };
        HANDLE tlook = CreateThread(NULL, 0, s5_timeout_looker, largs, 0, NULL);
        WaitForSingleObject(lready, 2000);
        Sleep(10);
        /* tlook is LIFO head; posting 88 makes tlook the sole looking waiter while t2 stays idle */
        PostQueuedCompletionStatus(c.port, 0, 88, NULL);
        WaitForSingleObject(ldone, 1000);
        /* tlook timed out (still alive, waiting on exit_ev -> no lim_thread_exit); now t1 blocks on exit_ev */
        SetEvent(c.block_ev);
        CHECK(WaitForSingleObject(c.go_ev, 600) == WAIT_OBJECT_0 && c.saw77 == 1,
              "sole-looker timeout handoff: t2 failed to wake for packet 88");
        SetEvent(c.exit_ev);
        for (int i = 0; i < 2; i++) PostQueuedCompletionStatus(c.port, 0, 0xDEAD, NULL);
        WaitForSingleObject(tlook, 5000);
        WaitForSingleObject(t1, 5000); WaitForSingleObject(t2, 5000);
        CloseHandle(tlook); CloseHandle(lready); CloseHandle(ldone);
        CloseHandle(t1); CloseHandle(t2);
        CloseHandle(c.port); CloseHandle(c.got_ev); CloseHandle(c.block_ev); CloseHandle(c.exit_ev); CloseHandle(c.go_ev);
    }

    /* Review #1: shared port with suspended waiter preserves FIFO order and wakes on resume */
    {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        HANDLE inh = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), port, GetCurrentProcess(), &inh, 0, TRUE, DUPLICATE_SAME_ACCESS), "dup port");
        struct sus_ctx w1 = { port, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
        HANDLE t1 = CreateThread(NULL, 0, sus_waiter, &w1, 0, NULL);
        WaitForSingleObject(w1.ready, 2000); Sleep(15);
        CHECK(SuspendThread(t1) != (DWORD)-1, "SuspendThread shared w1");
        Sleep(10);
        char self[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameA(NULL, self, sizeof self);
        sprintf(cmd, "\"%s\" s5_shared_child %llx", self, (unsigned long long)(ULONG_PTR)inh);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "spawn s5_shared_child");
        CloseHandle(pi.hThread);
        WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess);
        CloseHandle(inh);
        Sleep(30);
        DWORD n = 0; ULONG_PTR k = 0; OVERLAPPED *ov = NULL;
        CHECK(GetQueuedCompletionStatus(port, &n, &k, &ov, 500) && k == 10,
              "SUSW-2 shared port FIFO poll got k=%lu (want 10)", (unsigned long)k);
        CHECK(ResumeThread(t1) != (DWORD)-1, "ResumeThread shared w1");
        CHECK(WaitForSingleObject(w1.got_ev, 1000) == WAIT_OBJECT_0 && w1.got_key == 20,
              "SUSW-2 shared port resumed waiter got=%ld (want 20)", w1.got_key);
        WaitForSingleObject(t1, 5000); CloseHandle(t1);
        CloseHandle(w1.ready); CloseHandle(w1.got_ev);
        CloseHandle(port);
    }

    if (!fails) printf("TEST_PIPES_IOCP_1440 SCALE5 OK\n");
}

/* ================================================================ PCP-6 (cross-process pipe impersonation) */

static DWORD tok_priv_count(HANDLE tok)
{
    DWORD sz = 0;
    GetTokenInformation(tok, TokenPrivileges, NULL, 0, &sz);
    if (!sz) return 0xFFFFFFFF;
    TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)malloc(sz);
    DWORD cnt = 0xFFFFFFFF;
    if (tp && GetTokenInformation(tok, TokenPrivileges, tp, sz, &sz)) cnt = tp->PrivilegeCount;
    free(tp);
    return cnt;
}

static DWORD tok_il_rid(HANDLE tok)
{
    DWORD sz = 0;
    GetTokenInformation(tok, TokenIntegrityLevel, NULL, 0, &sz);
    if (!sz) return 0;
    TOKEN_MANDATORY_LABEL *tml = (TOKEN_MANDATORY_LABEL *)malloc(sz);
    DWORD rid = 0;
    if (tml && GetTokenInformation(tok, TokenIntegrityLevel, tml, sz, &sz) && tml->Label.Sid) {
        UCHAR n = *GetSidSubAuthorityCount(tml->Label.Sid);
        if (n > 0) rid = *GetSidSubAuthority(tml->Label.Sid, n - 1);
    }
    free(tml);
    return rid;
}

static DWORD tok_imp_level(HANDLE tok)
{
    DWORD lvl = 0xFFFFFFFF, sz = sizeof lvl;
    GetTokenInformation(tok, TokenImpersonationLevel, &lvl, sz, &sz);
    return lvl;
}

static HANDLE make_restricted_tok(BOOL low_il)
{
    HANDLE cur = NULL, res = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &cur)) return NULL;
    /* Strip all privileges except SeChangeNotifyPrivilege (or disable all -> keep 1) */
    DWORD sz = 0;
    GetTokenInformation(cur, TokenPrivileges, NULL, 0, &sz);
    TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)malloc(sz ? sz : 64);
    LUID keep = { 0 };
    LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &keep);
    LUID_AND_ATTRIBUTES *del = NULL;
    DWORD ndel = 0;
    if (tp && GetTokenInformation(cur, TokenPrivileges, tp, sz, &sz) && tp->PrivilegeCount > 1) {
        del = (LUID_AND_ATTRIBUTES *)calloc(tp->PrivilegeCount, sizeof *del);
        for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
            if (tp->Privileges[i].Luid.LowPart == keep.LowPart && tp->Privileges[i].Luid.HighPart == keep.HighPart) continue;
            del[ndel++].Luid = tp->Privileges[i].Luid;
        }
    }
    BOOL ok = CreateRestrictedToken(cur, 0, 0, NULL, ndel, del, 0, NULL, &res);
    free(del); free(tp); CloseHandle(cur);
    if (!ok) return NULL;
    if (low_il) {
        PSID low = NULL;
        if (ConvertStringSidToSidW(L"S-1-16-4096", &low)) {
            TOKEN_MANDATORY_LABEL tml = { { low, SE_GROUP_INTEGRITY } };
            SetTokenInformation(res, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(low));
            LocalFree(low);
        }
    }
    return res;
}

static int pcp6_child(const char *mode, const char *pname_a, const char *ev_a)
{
    WCHAR pname[128], evn[128];
    MultiByteToWideChar(CP_ACP, 0, pname_a, -1, pname, 128);
    MultiByteToWideChar(CP_ACP, 0, ev_a, -1, evn, 128);
    DWORD flags = 0;
    if (!strcmp(mode, "ident")) flags = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    else if (!strcmp(mode, "anon")) flags = SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
    else if (!strcmp(mode, "dyn")) flags = SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION | SECURITY_CONTEXT_TRACKING;
    HANDLE p = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, flags, NULL);
    if (p == INVALID_HANDLE_VALUE) return (int)GetLastError();
    HANDLE ev = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, evn);
    if (ev) WaitForSingleObject(ev, 5000);
    DWORD n = 0;
    WriteFile(p, "1", 1, &n, NULL);
    if (!strcmp(mode, "dyn")) {
        /* Switch thread token to a low-IL restricted token and write a 2nd byte */
        HANDLE rtok = make_restricted_tok(TRUE), itok = NULL;
        if (rtok && DuplicateTokenEx(rtok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &itok)) {
            SetThreadToken(NULL, itok);
            WriteFile(p, "2", 1, &n, NULL);
            RevertToSelf();
            CloseHandle(itok);
        }
        if (rtok) CloseHandle(rtok);
    }
    char ack = 0;
    ReadFile(p, &ack, 1, &n, NULL);
    CloseHandle(p);
    if (ev) CloseHandle(ev);
    return 0;
}

static HANDLE spawn_pcp6(HANDLE tok, const char *mode, const WCHAR *pname, const WCHAR *evn)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 256], mp[32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, mode, -1, mp, 32);
    swprintf(cmd, MAX_PATH + 256, L"\"%ls\" pcp6_child %ls %ls %ls", self, mp, pname, evn);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    BOOL ok = tok ? CreateProcessAsUserW(tok, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)
                  : CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn pcp6 %s: %lu", mode, GetLastError());
    if (!ok) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static int pcp6_shared_child(void)
{
    HANDLE p = GetStdHandle(STD_INPUT_HANDLE);
    DWORD n = 0; char ack = 0;
    WriteFile(p, "S", 1, &n, NULL);
    ReadFile(p, &ack, 1, &n, NULL);
    return 0;
}

static void test_pcp6(void)
{
    HANDLE ptok = NULL;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ptok);
    DWORD srv_privs = tok_priv_count(ptok);
    CloseHandle(ptok);
    CHECK(srv_privs >= 5, "server token expected >=5 privs, got %lu", srv_privs);

    HANDLE rtok = make_restricted_tok(FALSE);
    CHECK(rtok != NULL && tok_priv_count(rtok) <= 1, "restricted tok privs=%lu", rtok ? tok_priv_count(rtok) : 999);
    HANDLE ltok = make_restricted_tok(TRUE);
    CHECK(ltok != NULL && tok_il_rid(ltok) == 0x1000, "low-IL tok rid=%#lx", ltok ? tok_il_rid(ltok) : 0);

    PSECURITY_DESCRIPTOR sd = NULL;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;WD)S:(ML;;NW;;;LW)", SDDL_REVISION_1, &sd, NULL);
    SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE };

    /* Subtest A: restricted 1-priv client, default SQOS (dynamic) */
    {
        WCHAR pname[128], evn[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\pcp6_a_%lu", GetCurrentProcessId());
        swprintf(evn, 128, L"Local\\pcp6_ev_a_%lu", GetCurrentProcessId());
        HANDLE ev = CreateEventW(&sa, TRUE, FALSE, evn);
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW A: %lu", GetLastError());
        CHECK(!ImpersonateNamedPipeClient(srv) && GetLastError() == 1368, "before client: %lu", GetLastError());
        HANDLE ch = spawn_pcp6(rtok, "default", pname, evn);
        CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect A: %lu", GetLastError());
        CHECK(!ImpersonateNamedPipeClient(srv) && GetLastError() == 1368, "before read (default dynamic): %lu", GetLastError());
        SetEvent(ev);
        char b = 0; DWORD n = 0;
        CHECK(ReadFile(srv, &b, 1, &n, NULL) && n == 1, "read A: %lu", GetLastError());
        CHECK(ImpersonateNamedPipeClient(srv), "ImpersonateNamedPipeClient A: %lu", GetLastError());
        HANDLE tt = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt), "OpenThreadToken A: %lu", GetLastError());
        if (tt) {
            DWORD pc = tok_priv_count(tt), lvl = tok_imp_level(tt);
            CHECK(lvl == SecurityImpersonation, "PCP-6 A level=%lu (want 2)", lvl);
            CHECK(pc <= 1 && pc < srv_privs, "PCP-6 A got %lu privs (server has %lu)", pc, srv_privs);
            CloseHandle(tt);
        }
        RevertToSelf();
        WriteFile(srv, "k", 1, &n, NULL);
        WaitForSingleObject(ch, 5000); CloseHandle(ch); CloseHandle(srv); CloseHandle(ev);
    }

    /* Subtest B: low-integrity (0x1000) restricted client */
    {
        WCHAR pname[128], evn[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\pcp6_b_%lu", GetCurrentProcessId());
        swprintf(evn, 128, L"Local\\pcp6_ev_b_%lu", GetCurrentProcessId());
        HANDLE ev = CreateEventW(&sa, TRUE, TRUE, evn);
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
        HANDLE ch = spawn_pcp6(ltok, "default", pname, evn);
        CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect B");
        char b = 0; DWORD n = 0;
        CHECK(ReadFile(srv, &b, 1, &n, NULL) && n == 1, "read B");
        CHECK(ImpersonateNamedPipeClient(srv), "ImpersonateNamedPipeClient B: %lu", GetLastError());
        HANDLE tt = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
            DWORD il = tok_il_rid(tt), pc = tok_priv_count(tt);
            CHECK(il == 0x1000, "PCP-6 B integrity=%#lx (want 0x1000)", il);
            CHECK(pc <= 1, "PCP-6 B privs=%lu (want <=1)", pc);
            CloseHandle(tt);
        } else CHECK(0, "OpenThreadToken B: %lu", GetLastError());
        RevertToSelf();
        WriteFile(srv, "k", 1, &n, NULL);
        WaitForSingleObject(ch, 5000); CloseHandle(ch); CloseHandle(srv); CloseHandle(ev);
    }

    /* Subtest C: SECURITY_IDENTIFICATION (static -> works before read, level 1, client's privs) */
    {
        WCHAR pname[128], evn[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\pcp6_c_%lu", GetCurrentProcessId());
        swprintf(evn, 128, L"Local\\pcp6_ev_c_%lu", GetCurrentProcessId());
        HANDLE ev = CreateEventW(&sa, TRUE, FALSE, evn);
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
        HANDLE ch = spawn_pcp6(rtok, "ident", pname, evn);
        CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect C");
        CHECK(ImpersonateNamedPipeClient(srv), "Impersonate C before read: %lu", GetLastError());
        HANDLE tt = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
            CHECK(tok_imp_level(tt) == SecurityIdentification, "PCP-6 C level=%lu (want 1)", tok_imp_level(tt));
            CHECK(tok_priv_count(tt) <= 1, "PCP-6 C privs=%lu", tok_priv_count(tt));
            CloseHandle(tt);
        } else CHECK(0, "OpenThreadToken C: %lu", GetLastError());
        RevertToSelf();
        SetEvent(ev);
        char b = 0; DWORD n = 0;
        ReadFile(srv, &b, 1, &n, NULL);
        WriteFile(srv, "k", 1, &n, NULL);
        WaitForSingleObject(ch, 5000); CloseHandle(ch); CloseHandle(srv); CloseHandle(ev);
    }

    /* Subtest D: SECURITY_ANONYMOUS -> OpenThreadToken fails with 1347 */
    {
        WCHAR pname[128], evn[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\pcp6_d_%lu", GetCurrentProcessId());
        swprintf(evn, 128, L"Local\\pcp6_ev_d_%lu", GetCurrentProcessId());
        HANDLE ev = CreateEventW(&sa, TRUE, TRUE, evn);
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
        HANDLE ch = spawn_pcp6(rtok, "anon", pname, evn);
        CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect D");
        CHECK(ImpersonateNamedPipeClient(srv), "Impersonate D: %lu", GetLastError());
        HANDLE tt = NULL;
        BOOL ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt);
        DWORD err = GetLastError();
        if (tt) CloseHandle(tt);
        CHECK(!ok && err == 1347, "PCP-6 D anon OpenThreadToken ok=%d err=%lu (want 1347)", ok, err);
        RevertToSelf();
        char b = 0; DWORD n = 0;
        ReadFile(srv, &b, 1, &n, NULL);
        WriteFile(srv, "k", 1, &n, NULL);
        WaitForSingleObject(ch, 5000); CloseHandle(ch); CloseHandle(srv); CloseHandle(ev);
    }

    /* Subtest E: dynamic tracking across processes reflects client token change on 2nd write */
    {
        WCHAR pname[128], evn[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\pcp6_e_%lu", GetCurrentProcessId());
        swprintf(evn, 128, L"Local\\pcp6_ev_e_%lu", GetCurrentProcessId());
        HANDLE ev = CreateEventW(&sa, TRUE, TRUE, evn);
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
        HANDLE ch = spawn_pcp6(NULL, "dyn", pname, evn);
        CHECK(ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect E");
        char b = 0; DWORD n = 0;
        CHECK(ReadFile(srv, &b, 1, &n, NULL) && b == '1', "read E1");
        CHECK(ReadFile(srv, &b, 1, &n, NULL) && b == '2', "read E2");
        CHECK(ImpersonateNamedPipeClient(srv), "Impersonate E: %lu", GetLastError());
        HANDLE tt = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
            CHECK(tok_il_rid(tt) == 0x1000 && tok_priv_count(tt) <= 1,
                  "PCP-6 E dynamic il=%#lx privs=%lu", tok_il_rid(tt), tok_priv_count(tt));
            CloseHandle(tt);
        } else CHECK(0, "OpenThreadToken E: %lu", GetLastError());
        RevertToSelf();
        WriteFile(srv, "k", 1, &n, NULL);
        WaitForSingleObject(ch, 5000); CloseHandle(ch); CloseHandle(srv); CloseHandle(ev);
    }

    /* Subtest F (Review #11): in-process opened client handle inherited into low-IL child updates impersonation token */
    {
        WCHAR pname[128], self[MAX_PATH], cmd[MAX_PATH + 64];
        swprintf(pname, 128, L"\\\\.\\pipe\\pcp6_f_%lu", GetCurrentProcessId());
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
        SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, &sa_inh, OPEN_EXISTING, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "pcp6 F open: %lu", GetLastError());
        GetModuleFileNameW(NULL, self, MAX_PATH);
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" pcp6_shared_child", self);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = cli;
        si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        BOOL ok = CreateProcessAsUserW(ltok, NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn pcp6_shared_child: %lu", GetLastError());
        if (ok) {
            CloseHandle(pi.hThread);
            char b = 0; DWORD n = 0;
            CHECK(ReadFile(srv, &b, 1, &n, NULL) && b == 'S', "read F: %lu", GetLastError());
            CHECK(ImpersonateNamedPipeClient(srv), "Impersonate F: %lu", GetLastError());
            HANDLE tt = NULL;
            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
                CHECK(tok_il_rid(tt) == 0x1000 && tok_priv_count(tt) <= 1,
                      "PCP-6 F shared-client il=%#lx privs=%lu (want 0x1000 / <=1)", tok_il_rid(tt), tok_priv_count(tt));
                CloseHandle(tt);
            } else CHECK(0, "OpenThreadToken F: %lu", GetLastError());
            RevertToSelf();
            WriteFile(srv, "k", 1, &n, NULL);
            WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess);
        }
        CloseHandle(cli); CloseHandle(srv);
    }

    if (rtok) CloseHandle(rtok);
    if (ltok) CloseHandle(ltok);
    if (sd) LocalFree(sd);
    if (!fails) printf("TEST_PIPES_IOCP_1440 PCP6 OK\n");
}

/* ================================================================ PIB-3 (cross-process byte pipes) */

#define LONG_BYTES (1024 * 1024)
static char g_big[LONG_BYTES];
static char g_in[65536];
static DWORD g_pid;

static struct { const char *tag; HANDLE h; } g_evs[32];
static HANDLE named_ev(const char *tag)
{
    for (int i = 0; i < 32; i++) {
        if (g_evs[i].tag && !strcmp(g_evs[i].tag, tag)) return g_evs[i].h;
        if (!g_evs[i].tag) {
            char nm[96];
            sprintf(nm, "Local\\pib3_%lu_%s", g_pid, tag);
            g_evs[i].tag = tag;
            g_evs[i].h = CreateEventA(NULL, FALSE, FALSE, nm);
            return g_evs[i].h;
        }
    }
    return NULL;
}
static void tell(const char *tag) { SetEvent(named_ev(tag)); }
static void await(const char *tag)
{
    CHECK(WaitForSingleObject(named_ev(tag), 5000) == WAIT_OBJECT_0, "await %s timeout", tag);
}

struct wr_call { HANDLE h, th; const void *buf; DWORD len, n, err; BOOL ok; };
static DWORD WINAPI wr_proc(void *a)
{
    struct wr_call *c = (struct wr_call *)a;
    c->n = 0; c->ok = WriteFile(c->h, c->buf, c->len, &c->n, NULL); c->err = c->ok ? 0 : GetLastError();
    return 0;
}
static void start_wr(struct wr_call *c, HANDLE h, const void *buf, DWORD len)
{
    memset(c, 0, sizeof *c); c->h = h; c->buf = buf; c->len = len;
    c->th = CreateThread(NULL, 0, wr_proc, c, 0, NULL);
}
static BOOL wait_wr(struct wr_call *c, DWORD ms)
{
    if (WaitForSingleObject(c->th, ms) != WAIT_OBJECT_0) return FALSE;
    CloseHandle(c->th); c->th = NULL; return TRUE;
}

static HANDLE spawn_pib3(const char *role, HANDLE inh_stdin)
{
    char self[MAX_PATH], cmd[MAX_PATH + 96];
    GetModuleFileNameA(NULL, self, sizeof self);
    sprintf(cmd, "\"%s\" %s %lu", self, role, g_pid);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    if (inh_stdin) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = inh_stdin;
        si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, inh_stdin != NULL, 0, NULL, NULL, &si, &pi), "spawn %s: %lu", role, GetLastError());
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static DWORD pipe_unread(HANDLE h)
{
    DWORD av = 0xBAD;
    return PeekNamedPipe(h, NULL, 0, NULL, &av, NULL) ? av : 0xBAD;
}

static int pib3_child_main(void)
{
    char pn[96]; sprintf(pn, "\\\\.\\pipe\\pib3_%lu", g_pid);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE h = CreateFileA(pn, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "client open: %lu", GetLastError());
    memset(g_big, 'A', LONG_BYTES);

    /* Subtest A: 1MB blocking write + 4 local short writers + 4 cross-process short writers */
    struct wr_call a, b[4];
    start_wr(&a, h, g_big, LONG_BYTES);
    Sleep(30);
    CHECK(!wait_wr(&a, 0), "1MB write should block");
    for (int i = 0; i < 4; i++) start_wr(&b[i], h, "bbbbb", 5);
    HANDLE p2 = spawn_pib3("pib3_child2", h);
    await("c2_ready");
    Sleep(20);
    tell("start_read");
    CHECK(wait_wr(&a, 5000) && a.ok && a.n == LONG_BYTES, "long write ok=%d err=%lu n=%lu", a.ok, a.err, a.n);
    for (int i = 0; i < 4; i++) CHECK(wait_wr(&b[i], 5000) && b[i].ok && b[i].n == 5, "short %d", i);
    WaitForSingleObject(p2, 5000); CloseHandle(p2);
    await("counted");

    /* Subtest B: cancel after 0, 100, 4096 bytes read */
    for (int i = 0; i < 3; i++) {
        start_wr(&a, h, g_big, LONG_BYTES);
        Sleep(30);
        tell("waits"); await("part_read");
        CHECK(!wait_wr(&a, 0) && CancelSynchronousIo(a.th), "CancelSynchronousIo %d: %lu", i, GetLastError());
        CHECK(wait_wr(&a, 2000) && !a.ok && a.err == ERROR_OPERATION_ABORTED && a.n == 0,
              "cancel %d: ok=%d err=%lu n=%lu", i, a.ok, a.err, a.n);
        CHECK(FlushFileBuffers(h), "FlushFileBuffers after cancel %d: %lu", i, GetLastError());
        tell("cancelled"); await("checked_empty");
        DWORD n = 0;
        CHECK(WriteFile(h, "hello", 5, &n, NULL) && n == 5, "write hello %d: %lu", i, GetLastError());
        await("next");
    }

    /* Subtest E (Review #8): 10 alternating valid 2B writes + cancelled 1MB writes on 64KB pipe */
    {
        char pne[96]; sprintf(pne, "\\\\.\\pipe\\pib3_mv_%lu", g_pid);
        await("mv_ready");
        HANDLE he = CreateFileA(pne, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(he != INVALID_HANDLE_VALUE, "mv client open: %lu", GetLastError());
        char pref[4096];
        memset(pref, 'P', sizeof pref);
        DWORD wn = 0;
        /* Write 11 separate 4KB prefix chunks (44KB << 128KB quota) so server frees 4KB/round (> skb overhead) without reaching voids[0] */
        for (int i = 0; i < 11; i++) CHECK(WriteFile(he, pref, sizeof pref, &wn, NULL) && wn == sizeof pref, "mv pref %d", i);
        for (int i = 0; i < 10; i++) {
            if (i > 0) { tell("mv_free1"); await("mv_freed"); }
            char tag[2] = { 'v', (char)('0' + i) };
            CHECK(WriteFile(he, tag, 2, &wn, NULL) && wn == 2, "many_voids valid %d: %lu", i, GetLastError());
            start_wr(&a, he, g_big, LONG_BYTES);
            Sleep(15);
            CHECK(!wait_wr(&a, 0) && CancelSynchronousIo(a.th), "many_voids cancel %d: %lu", i, GetLastError());
            CHECK(wait_wr(&a, 2000) && !a.ok && a.err == ERROR_OPERATION_ABORTED, "many_voids wait %d", i);
        }
        tell("many_voids_done"); await("many_voids_checked");
        CloseHandle(he);
    }

    /* Subtest C: TerminateThread during blocking 1MB write */
    start_wr(&a, h, g_big, LONG_BYTES);
    Sleep(30);
    CHECK(TerminateThread(a.th, 0), "TerminateThread: %lu", GetLastError());
    wait_wr(&a, 2000);
    DWORD n = 0;
    CHECK(WriteFile(h, "ccc", 3, &n, NULL) && n == 3, "write ccc: %lu", GetLastError());
    tell("term_done"); await("done_all");
    CloseHandle(h);
    return fails;
}

static int pib3_child2(void)
{
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    struct wr_call b[4];
    for (int i = 0; i < 4; i++) start_wr(&b[i], h, "bbbbb", 5);
    tell("c2_ready");
    for (int i = 0; i < 4; i++) CHECK(wait_wr(&b[i], 5000) && b[i].ok && b[i].n == 5, "c2 short %d", i);
    return fails;
}

static int pib3_child_kill(void)
{
    char pn[96]; sprintf(pn, "\\\\.\\pipe\\pib3_k_%lu", g_pid);
    HANDLE h = CreateFileA(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    memset(g_big, 'K', LONG_BYTES);
    struct wr_call a;
    start_wr(&a, h, g_big, LONG_BYTES);
    Sleep(30);
    tell("kill_ready");
    Sleep(15000);
    return 1;
}

static int pib3_child_zero(void)
{
    char pn[96]; sprintf(pn, "\\\\.\\pipe\\pib3_z_%lu", g_pid);
    HANDLE h = CreateFileA(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "zero open: %lu", GetLastError());
    memset(g_big, 'Z', LONG_BYTES);
    struct wr_call a;
    start_wr(&a, h, g_big, LONG_BYTES);
    Sleep(25);
    CHECK(!wait_wr(&a, 0) && CancelSynchronousIo(a.th), "zero cancel: %lu", GetLastError());
    CHECK(wait_wr(&a, 2000) && !a.ok && a.err == ERROR_OPERATION_ABORTED, "zero wait");
    DWORD n = 0;
    CHECK(WriteFile(h, "hello", 5, &n, NULL) && n == 5, "zero write hello: %lu", GetLastError());
    tell("z_done"); await("z_read");
    CloseHandle(h);
    return fails;
}

static void test_pib3(void)
{
    g_pid = GetCurrentProcessId();
    char pn[96]; sprintf(pn, "\\\\.\\pipe\\pib3_%lu", g_pid);
    HANDLE s = CreateNamedPipeA(pn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "server pipe: %lu", GetLastError());
    HANDLE ch = spawn_pib3("pib3_child", NULL);
    CHECK(ConnectNamedPipe(s, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect: %lu", GetLastError());
    await("start_read");

    /* Subtest A */
    DWORD got = 0, acnt = 0, aruns = 0, n = 0;
    char prev = 0;
    while (got < LONG_BYTES + 40) {
        if (!ReadFile(s, g_in, 777, &n, NULL)) break;
        for (DWORD i = 0; i < n; i++) {
            if (g_in[i] == 'A') { acnt++; if (prev != 'A') aruns++; }
            prev = g_in[i];
        }
        got += n;
    }
    CHECK(got == LONG_BYTES + 40 && acnt == LONG_BYTES && aruns == 1,
          "PIB-3 interleave: got=%lu A=%lu runs=%lu (want 1)", got, acnt, aruns);
    tell("counted");

    /* Subtest B */
    static const DWORD parts[3] = { 0, 100, 4096 };
    for (int i = 0; i < 3; i++) {
        await("waits");
        DWORD av = pipe_unread(s);
        CHECK(av == LONG_BYTES, "PIB-3 before cancel %d avail=%lu (want %d)", i, av, LONG_BYTES);
        if (parts[i]) CHECK(ReadFile(s, g_in, parts[i], &n, NULL) && n == parts[i], "part read %d: %lu", i, GetLastError());
        tell("part_read"); await("cancelled");
        av = pipe_unread(s);
        CHECK(av == 0, "PIB-3 after cancel %d avail=%lu (want 0)", i, av);
        tell("checked_empty");
        n = 0;
        CHECK(ReadFile(s, g_in, 50, &n, NULL) && n == 5 && !memcmp(g_in, "hello", 5),
              "PIB-3 after cancel %d next read n=%lu err=%lu", i, n, GetLastError());
        tell("next");
    }

    /* Subtest E (Review #8): 10 alternating valid 2B writes + cancelled 1MB writes on 64KB pipe */
    {
        char pne[96]; sprintf(pne, "\\\\.\\pipe\\pib3_mv_%lu", g_pid);
        HANDLE se = CreateNamedPipeA(pne, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 131072, 131072, 0, NULL);
        CHECK(se != INVALID_HANDLE_VALUE, "mv server pipe: %lu", GetLastError());
        tell("mv_ready");
        CHECK(ConnectNamedPipe(se, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "mv connect");
        for (int i = 1; i < 10; i++) {
            await("mv_free1");
            DWORD gotp = 0;
            while (gotp < 4096) {
                n = 0;
                if (!ReadFile(se, g_in, 4096 - gotp, &n, NULL) || !n) break;
                gotp += n;
            }
            CHECK(gotp == 4096, "mv free pref %d got=%lu", i, gotp);
            tell("mv_freed");
        }
        await("many_voids_done");
        /* Drain remaining 2 * 4096 = 8192 bytes of 'P' prefix */
        DWORD remp = 8192;
        while (remp > 0) {
            n = 0;
            if (!ReadFile(se, g_in, remp, &n, NULL) || !n) break;
            remp -= n;
        }
        CHECK(remp == 0, "mv rem pref=%lu", remp);
        char got20[21] = { 0 };
        DWORD rtot = 0;
        while (rtot < 20) {
            n = 0;
            if (!ReadFile(se, got20 + rtot, 20 - rtot, &n, NULL) || !n) break;
            rtot += n;
        }
        CHECK(rtot == 20 && !memcmp(got20, "v0v1v2v3v4v5v6v7v8v9", 20),
              "PIB-3 >8 voids: rtot=%lu got='%.20s'", rtot, got20);
        tell("many_voids_checked");
        CloseHandle(se);
    }

    /* Subtest C */
    await("term_done");
    n = 0;
    CHECK(ReadFile(s, g_in, 50, &n, NULL) && n == 3 && !memcmp(g_in, "ccc", 3),
          "PIB-3 after TerminateThread n=%lu err=%lu", n, GetLastError());
    tell("done_all");
    WaitForSingleObject(ch, 5000);
    DWORD ec = 0; GetExitCodeProcess(ch, &ec); CHECK(ec == 0, "pib3_child exit=%lu", ec);
    CloseHandle(ch); CloseHandle(s);

    /* Subtest D: writer killed with 0 and 100 bytes read */
    static const DWORD kparts[2] = { 0, 100 };
    for (int i = 0; i < 2; i++) {
        sprintf(pn, "\\\\.\\pipe\\pib3_k_%lu", g_pid);
        HANDLE sk = CreateNamedPipeA(pn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        HANDLE ck = spawn_pib3("pib3_kill", NULL);
        CHECK(ConnectNamedPipe(sk, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect kill %d", i);
        await("kill_ready");
        if (kparts[i]) CHECK(ReadFile(sk, g_in, kparts[i], &n, NULL) && n == kparts[i], "kill part %d", i);
        TerminateProcess(ck, 9);
        WaitForSingleObject(ck, 3000); CloseHandle(ck);
        n = 0;
        BOOL ok = ReadFile(sk, g_in, 50, &n, NULL);
        DWORD err = GetLastError();
        CHECK(!ok && err == ERROR_BROKEN_PIPE && n == 0,
              "PIB-3 killed %d: ok=%d err=%lu n=%lu (want 0/109/0)", i, ok, err, n);
        CloseHandle(sk);
    }

    /* Subtest F (Review #10b): quota==0 byte pipe cancel + immediate 5B write */
    {
        sprintf(pn, "\\\\.\\pipe\\pib3_z_%lu", g_pid);
        HANDLE sz = CreateNamedPipeA(pn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 0, 0, 0, NULL);
        HANDLE cz = spawn_pib3("pib3_zero", NULL);
        CHECK(ConnectNamedPipe(sz, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "connect zero");
        await("z_done");
        n = 0;
        CHECK(ReadFile(sz, g_in, 50, &n, NULL) && n == 5 && !memcmp(g_in, "hello", 5),
              "PIB-3 quota=0 next read n=%lu err=%lu", n, GetLastError());
        tell("z_read");
        WaitForSingleObject(cz, 3000);
        DWORD zec = 0; GetExitCodeProcess(cz, &zec); CHECK(zec == 0, "pib3_zero exit=%lu", zec);
        CloseHandle(cz); CloseHandle(sz);
    }

    if (!fails) printf("TEST_PIPES_IOCP_1440 PIB3 OK\n");
}

/* ================================================================ MISC (PIP-2, URR-5, PRACE-2) */

struct pip2_ctx {
    HANDLE dir;
    HANDLE started;
    HANDLE done_ev;
    BOOL ok;
    DWORD bytes, err;
};

static DWORD WINAPI pip2_reader(void *arg)
{
    struct pip2_ctx *c = (struct pip2_ctx *)arg;
    BYTE buf[1024] __attribute__((aligned(8)));
    SetEvent(c->started);
    c->ok = ReadDirectoryChangesW(c->dir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &c->bytes, NULL, NULL);
    c->err = c->ok ? 0 : GetLastError();
    SetEvent(c->done_ev);
    return 0;
}

static DWORD WINAPI pip2_closer(void *arg)
{
    HANDLE *p = (HANDLE *)arg;
    BOOL ok = CloseHandle(p[0]);
    SetEvent(p[1]);
    return ok ? 0 : 1;
}

static void test_pip2(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lspip2_1440_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    /* Case 1: CloseHandle waits for sync ReadDirectoryChangesW until a real file change completes it */
    {
        HANDLE d = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(d != INVALID_HANDLE_VALUE, "open sync dir: %lu", GetLastError());
        struct pip2_ctx c = { d, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), FALSE, 0, 0 };
        HANDLE tr = CreateThread(NULL, 0, pip2_reader, &c, 0, NULL);
        WaitForSingleObject(c.started, 2000); Sleep(40);
        HANDLE close_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE args[2] = { d, close_ev };
        HANDLE tc = CreateThread(NULL, 0, pip2_closer, args, 0, NULL);
        /* CloseHandle MUST still be waiting after 80ms, and ReadDirectoryChangesW MUST NOT have failed */
        CHECK(WaitForSingleObject(close_ev, 80) == WAIT_TIMEOUT, "PIP-2 CloseHandle returned before sync ReadDirectoryChangesW ended!");
        CHECK(WaitForSingleObject(c.done_ev, 0) == WAIT_TIMEOUT, "PIP-2 CloseHandle aborted sync ReadDirectoryChangesW (err=%lu)!", c.err);
        /* Trigger a directory change -> reader succeeds, then CloseHandle returns */
        swprintf(fpath, MAX_PATH, L"%ls\\a.txt", dir);
        HANDLE f = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        CHECK(WaitForSingleObject(c.done_ev, 2000) == WAIT_OBJECT_0 && c.ok && c.bytes > 0,
              "PIP-2 reader after change ok=%d bytes=%lu err=%lu", c.ok, c.bytes, c.err);
        CHECK(WaitForSingleObject(close_ev, 2000) == WAIT_OBJECT_0, "PIP-2 CloseHandle did not finish after reader returned");
        WaitForSingleObject(tr, 2000); WaitForSingleObject(tc, 2000);
        CloseHandle(tr); CloseHandle(tc); CloseHandle(c.started); CloseHandle(c.done_ev); CloseHandle(close_ev);
    }

    /* Case 2: CancelSynchronousIo unblocks both sync ReadDirectoryChangesW and waiting CloseHandle */
    {
        HANDLE d = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        struct pip2_ctx c = { d, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), FALSE, 0, 0 };
        HANDLE tr = CreateThread(NULL, 0, pip2_reader, &c, 0, NULL);
        WaitForSingleObject(c.started, 2000); Sleep(40);
        HANDLE close_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE args[2] = { d, close_ev };
        HANDLE tc = CreateThread(NULL, 0, pip2_closer, args, 0, NULL);
        CHECK(WaitForSingleObject(close_ev, 60) == WAIT_TIMEOUT, "PIP-2 case2 CloseHandle returned early");
        CHECK(CancelSynchronousIo(tr), "PIP-2 CancelSynchronousIo: %lu", GetLastError());
        CHECK(WaitForSingleObject(c.done_ev, 2000) == WAIT_OBJECT_0 && !c.ok && c.err == ERROR_OPERATION_ABORTED,
              "PIP-2 case2 reader ok=%d err=%lu", c.ok, c.err);
        CHECK(WaitForSingleObject(close_ev, 2000) == WAIT_OBJECT_0, "PIP-2 case2 CloseHandle hung after cancel");
        WaitForSingleObject(tr, 2000); WaitForSingleObject(tc, 2000);
        CloseHandle(tr); CloseHandle(tc); CloseHandle(c.started); CloseHandle(c.done_ev); CloseHandle(close_ev);
    }
    RemoveDirectoryW(dir);
}

static void test_urr5(void)
{
    /* FIFO ordering of multiple pending overlapped reads on a cross-process pipe (AF_UNIX + worker()) */
    for (int msg = 0; msg < 2; msg++) {
        char pn[96], self[MAX_PATH], cmd[MAX_PATH + 96];
        sprintf(pn, "\\\\.\\pipe\\urr5x_%lu_%d", GetCurrentProcessId(), msg);
        HANDLE s = CreateNamedPipeA(pn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                    (msg ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : PIPE_TYPE_BYTE) | PIPE_WAIT,
                                    1, 4096, 4096, 0, NULL);
        GetModuleFileNameA(NULL, self, sizeof self);
        sprintf(cmd, "\"%s\" urr5_child %s", self, pn);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn urr5");
        CloseHandle(pi.hThread);
        OVERLAPPED cov = { 0 }; cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!ConnectNamedPipe(s, &cov) && GetLastError() == ERROR_IO_PENDING) {
            DWORD dn = 0; GetOverlappedResult(s, &cov, &dn, TRUE);
        }
        CloseHandle(cov.hEvent);

        enum { N = 16 };
        OVERLAPPED ov[N];
        DWORD vals[N];
        memset(ov, 0, sizeof ov);
        memset(vals, 0xFF, sizeof vals);
        for (int i = 0; i < N; i++) {
            ov[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD dn = 0;
            BOOL ok = ReadFile(s, &vals[i], sizeof(DWORD), &dn, &ov[i]);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "urr5 msg=%d read %d ok=%d err=%lu", msg, i, ok, GetLastError());
        }
        /* Tell child to start writing 0..N-1 by writing 1 byte */
        OVERLAPPED wov = { 0 }; wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wn = 0; char go = 'G';
        if (!WriteFile(s, &go, 1, &wn, &wov) && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(s, &wov, &wn, TRUE);
        CloseHandle(wov.hEvent);

        int ooo = 0;
        for (int i = 0; i < N; i++) {
            DWORD dn = 0;
            CHECK(GetOverlappedResult(s, &ov[i], &dn, TRUE) && dn == sizeof(DWORD), "urr5 msg=%d res %d", msg, i);
            if (vals[i] != (DWORD)i) ooo++;
            CloseHandle(ov[i].hEvent);
        }
        CHECK(ooo == 0, "URR-5 msg=%d out-of-order reads=%d/%d (first=%lu)", msg, ooo, N, vals[0]);
        WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(s);
    }
}

static int urr5_child(const char *pn)
{
    HANDLE c = CreateFileA(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (c == INVALID_HANDLE_VALUE) return 1;
    char go = 0; DWORD n = 0;
    ReadFile(c, &go, 1, &n, NULL);
    for (DWORD i = 0; i < 16; i++) {
        WriteFile(c, &i, sizeof i, &n, NULL);
        Sleep(2);
    }
    CloseHandle(c);
    return 0;
}

struct cow_arg { HANDLE r; BYTE *dst; BYTE want; HANDLE go; BOOL ok; DWORD n, err; };
static DWORD WINAPI cow_reader(void *a)
{
    struct cow_arg *c = (struct cow_arg *)a;
    WaitForSingleObject(c->go, 5000);
    c->ok = ReadFile(c->r, c->dst, 64, &c->n, NULL);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

static void test_prace2(void)
{
    /* Concurrent ReadFile into two halves of the same freshly mapped PAGE_WRITECOPY page */
    WCHAR tmp[MAX_PATH], fp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(fp, MAX_PATH, L"%lsprace2_1440_%lu.bin", tmp, GetCurrentProcessId());
    HANDLE f = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    BYTE z[4096]; memset(z, 0x55, sizeof z); DWORD wn = 0;
    for (int i = 0; i < 64; i++) WriteFile(f, z, sizeof z, &wn, NULL);
    HANDLE m = CreateFileMappingW(f, NULL, PAGE_WRITECOPY, 0, 0, NULL);
    BYTE *base = (BYTE *)MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 0);
    CHECK(base != NULL, "MapViewOfFile PAGE_WRITECOPY: %lu", GetLastError());
    if (base) {
        for (int round = 0; round < 64; round++) {
            HANDLE r1, w1, r2, w2;
            CreatePipe(&r1, &w1, NULL, 4096); CreatePipe(&r2, &w2, NULL, 4096);
            BYTE b1[64], b2[64]; memset(b1, 0xA1, 64); memset(b2, 0xB2, 64);
            WriteFile(w1, b1, 64, &wn, NULL); WriteFile(w2, b2, 64, &wn, NULL);
            HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
            BYTE *pg = base + (size_t)round * 4096;
            struct cow_arg a1 = { r1, pg, 0xA1, go, FALSE, 0, 0 };
            struct cow_arg a2 = { r2, pg + 2048, 0xB2, go, FALSE, 0, 0 };
            HANDLE t1 = CreateThread(NULL, 0, cow_reader, &a1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, cow_reader, &a2, 0, NULL);
            Sleep(1);
            SetEvent(go);
            WaitForSingleObject(t1, 5000); WaitForSingleObject(t2, 5000);
            CHECK(a1.ok && a1.n == 64 && pg[0] == 0xA1, "PRACE-2 r%d t1 ok=%d err=%lu", round, a1.ok, a1.err);
            CHECK(a2.ok && a2.n == 64 && pg[2048] == 0xB2, "PRACE-2 r%d t2 ok=%d err=%lu", round, a2.ok, a2.err);
            CloseHandle(t1); CloseHandle(t2); CloseHandle(go);
            CloseHandle(r1); CloseHandle(w1); CloseHandle(r2); CloseHandle(w2);
        }
        UnmapViewOfFile(base);
    }
    CloseHandle(m); CloseHandle(f);
}

static void test_misc(void)
{
    test_pip2();
    test_urr5();
    test_prace2();
    if (!fails) printf("TEST_PIPES_IOCP_1440 MISC OK\n");
}

/* ================================================================ BENCH (PCR2-3 check) */

static int bench_child(const char *pn, DWORD sz)
{
    HANDLE h = CreateFileA(pn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    char *buf = (char *)malloc(sz);
    memset(buf, 0x42, sz);
    DWORD n = 0;
    while (WriteFile(h, buf, sz, &n, NULL) && n == sz) {}
    free(buf); CloseHandle(h);
    return 0;
}

static void run_bench(void)
{
    static const DWORD sizes[] = { 32768, 50000, 65536, 262144 };
    char self[MAX_PATH]; GetModuleFileNameA(NULL, self, sizeof self);
    for (int i = 0; i < 4; i++) {
        DWORD sz = sizes[i];
        char pn[96], cmd[MAX_PATH + 128];
        sprintf(pn, "\\\\.\\pipe\\pib3_b_%lu_%lu", GetCurrentProcessId(), sz);
        HANDLE s = CreateNamedPipeA(pn, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 65536, 65536, 0, NULL);
        sprintf(cmd, "\"%s\" bench_child %s %lu", self, pn, sz);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CloseHandle(pi.hThread);
        ConnectNamedPipe(s, NULL);
        char *buf = (char *)malloc(sz);
        ULONGLONG t0 = GetTickCount64(), tot = 0;
        DWORD n = 0;
        while (GetTickCount64() - t0 < 400) {
            if (!ReadFile(s, buf, sz, &n, NULL) || !n) break;
            tot += n;
        }
        ULONGLONG dt = GetTickCount64() - t0;
        if (!dt) dt = 1;
        printf("BENCH size=%lu MB/s=%.1f\n", sz, (double)tot / ((double)dt * 1000.0));
        CloseHandle(s);
        WaitForSingleObject(pi.hProcess, 3000); CloseHandle(pi.hProcess);
        free(buf);
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    if (!strcmp(what, "scale5")) test_scale5();
    else if (!strcmp(what, "s5_shared_child") && argc >= 3) return s5_shared_child(argv[2]);
    else if (!strcmp(what, "pcp6")) test_pcp6();
    else if (!strcmp(what, "pcp6_child") && argc >= 5) return pcp6_child(argv[2], argv[3], argv[4]);
    else if (!strcmp(what, "pcp6_shared_child")) return pcp6_shared_child();
    else if (!strcmp(what, "pib3")) test_pib3();
    else if (!strcmp(what, "pib3_child") && argc >= 3) { g_pid = (DWORD)strtoul(argv[2], NULL, 10); return pib3_child_main(); }
    else if (!strcmp(what, "pib3_child2") && argc >= 3) { g_pid = (DWORD)strtoul(argv[2], NULL, 10); return pib3_child2(); }
    else if (!strcmp(what, "pib3_kill") && argc >= 3) { g_pid = (DWORD)strtoul(argv[2], NULL, 10); return pib3_child_kill(); }
    else if (!strcmp(what, "pib3_zero") && argc >= 3) { g_pid = (DWORD)strtoul(argv[2], NULL, 10); return pib3_child_zero(); }
    else if (!strcmp(what, "misc")) test_misc();
    else if (!strcmp(what, "urr5_child") && argc >= 3) return urr5_child(argv[2]);
    else if (!strcmp(what, "bench")) run_bench();
    else if (!strcmp(what, "bench_child") && argc >= 4) return bench_child(argv[2], (DWORD)strtoul(argv[3], NULL, 10));
    else { printf("usage: %s scale5|pcp6|pib3|misc|bench\n", argv[0]); return 2; }
    return fails != 0;
}
