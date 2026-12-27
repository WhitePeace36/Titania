/*
 * DayZ 12-min live-game performance & exit diagnostics contract tests:
 *  1. Contended multi-thread sync (wait_core spin-budget cap):
 *     - 8-worker semaphore batch producer-consumer (enfWorkShort pattern)
 *     - 2-thread auto-reset event ping-pong (enfMain <-> rvFileServerAsync)
 *     - WaitForMultipleObjects (wait-any, wait-all), timeout, abandoned mutex
 *  2. GetTickCount / GetTickCount64 / timeGetTime / QueryPerformanceCounter:
 *     - Tight single-thread & multi-thread monotonicity (zero regressions)
 *     - Exact cross-API coherence (GetTickCount == (DWORD)GetTickCount64,
 *       timeGetTime bracketed by GetTickCount, Sleep(50) QPC agreement)
 *  3. VirtualAlloc(MEM_RESERVE) -> repeated MEM_COMMIT / MEM_DECOMMIT cycles:
 *     - 4,000 commit/decommit/recommit cycles verifying zero-fill on recommit,
 *       VirtualQuery state transitions, SEH fault on decommitted read, VirtualAlloc2
 *  4. Hang mode ("hang <ready_file>") for external SIGINT/SIGTERM stack dump
 *     under TITANIA_DEBUG=0 + TITANIA_LOG and clean-exit zero-noise checks.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

/* ---- Part 1: Contended sync contracts ---- */
static HANDLE g_sem;
static volatile LONG g_sem_stop;
static volatile LONG g_sem_consumed;
static volatile LONG g_sem_errors;

static DWORD WINAPI sem_worker(void *arg)
{
    (void)arg;
    for (;;) {
        DWORD r = WaitForSingleObject(g_sem, 3000);
        if (r != WAIT_OBJECT_0) {
            InterlockedIncrement(&g_sem_errors);
            break;
        }
        if (InterlockedCompareExchange(&g_sem_stop, 0, 0)) break;
        InterlockedIncrement(&g_sem_consumed);
    }
    return 0;
}

static HANDLE g_ping_ev, g_pong_ev;
static volatile LONG g_pong_count;

static DWORD WINAPI ping_pong_worker(void *arg)
{
    int rounds = *(int *)arg;
    for (int i = 0; i < rounds; i++) {
        if (WaitForSingleObject(g_ping_ev, 3000) != WAIT_OBJECT_0) return 1;
        InterlockedIncrement(&g_pong_count);
        if (!SetEvent(g_pong_ev)) return 2;
    }
    return 0;
}

static DWORD WINAPI abandon_mutex_worker(void *arg)
{
    HANDLE mtx = (HANDLE)arg;
    if (WaitForSingleObject(mtx, 2000) != WAIT_OBJECT_0) return 1;
    /* Intentionally exit while holding mtx to verify WAIT_ABANDONED_0. */
    return 0;
}

static DWORD WINAPI signal_delayed_worker(void *arg)
{
    HANDLE *evs = (HANDLE *)arg;
    Sleep(5);
    SetEvent(evs[0]);
    Sleep(5);
    SetEvent(evs[1]);
    Sleep(5);
    SetEvent(evs[2]);
    return 0;
}

static void test_sync_contracts(void)
{
    /* 1a. 8-worker contended semaphore batching (enfWorkShort 0..7 pattern)
     * Max unreleased per 16-batch drain window is 2*(1+..+8)=72, plus 8 stop posts -> cap 128. */
    g_sem = CreateSemaphoreA(NULL, 0, 128, NULL);
    CHECK(g_sem != NULL, "CreateSemaphoreA");
    g_sem_stop = 0;
    g_sem_consumed = 0;
    g_sem_errors = 0;

    HANDLE workers[8];
    for (int i = 0; i < 8; i++) {
        workers[i] = CreateThread(NULL, 0, sem_worker, NULL, 0, NULL);
        CHECK(workers[i] != NULL, "CreateThread sem_worker %d", i);
    }

    ULONGLONG t0 = GetTickCount64();
    LONG expected = 0;
    for (int b = 0; b < 256; b++) {
        LONG batch = (b & 7) + 1; /* 1..8 releases per batch */
        LONG prev = -1;
        CHECK(ReleaseSemaphore(g_sem, batch, &prev), "ReleaseSemaphore batch %d", b);
        expected += batch;
        /* Drain every 16 batches so queue stays active without overflowing max=64 */
        if ((b & 15) == 15) {
            ULONGLONG wait_start = GetTickCount64();
            while (InterlockedCompareExchange(&g_sem_consumed, 0, 0) < expected) {
                if (GetTickCount64() - wait_start > 2500) break;
                SwitchToThread();
            }
        }
    }
    ULONGLONG wait_start = GetTickCount64();
    while (InterlockedCompareExchange(&g_sem_consumed, 0, 0) < expected) {
        if (GetTickCount64() - wait_start > 2500) break;
        Sleep(1);
    }
    ULONGLONG dt_sem = GetTickCount64() - t0;
    CHECK(g_sem_consumed == expected, "sem consumed=%ld expected=%ld", (long)g_sem_consumed, (long)expected);
    CHECK(g_sem_errors == 0, "sem worker errors=%ld", (long)g_sem_errors);
    CHECK(WaitForSingleObject(g_sem, 0) == WAIT_TIMEOUT, "semaphore should be drained");
    CHECK(dt_sem < 2500, "semaphore stress took %llu ms", (unsigned long long)dt_sem);

    InterlockedExchange(&g_sem_stop, 1);
    CHECK(ReleaseSemaphore(g_sem, 8, NULL), "ReleaseSemaphore stop");
    CHECK(WaitForMultipleObjects(8, workers, TRUE, 3000) == WAIT_OBJECT_0, "join 8 sem workers");
    for (int i = 0; i < 8; i++) CloseHandle(workers[i]);
    CloseHandle(g_sem);

    /* 1b. 2-thread auto-reset event ping-pong */
    g_ping_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_pong_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(g_ping_ev && g_pong_ev, "CreateEventA ping/pong");
    g_pong_count = 0;
    int rounds = 2000;
    HANDLE pp = CreateThread(NULL, 0, ping_pong_worker, &rounds, 0, NULL);
    CHECK(pp != NULL, "CreateThread ping_pong");
    t0 = GetTickCount64();
    for (int i = 0; i < rounds; i++) {
        CHECK(SetEvent(g_ping_ev), "SetEvent ping %d", i);
        if (WaitForSingleObject(g_pong_ev, 3000) != WAIT_OBJECT_0) {
            CHECK(0, "WaitForSingleObject pong timed out at %d", i);
            break;
        }
    }
    ULONGLONG dt_pp = GetTickCount64() - t0;
    CHECK(WaitForSingleObject(pp, 3000) == WAIT_OBJECT_0, "join ping_pong");
    DWORD pp_rc = 99;
    GetExitCodeThread(pp, &pp_rc);
    CHECK(pp_rc == 0 && g_pong_count == rounds, "ping_pong rc=%lu count=%ld", (unsigned long)pp_rc, (long)g_pong_count);
    CHECK(dt_pp < 2500, "ping_pong took %llu ms", (unsigned long long)dt_pp);
    CloseHandle(pp);
    CloseHandle(g_ping_ev);
    CloseHandle(g_pong_ev);

    /* 1c. WaitForMultipleObjects wait-any, wait-all, timeout, abandoned mutex */
    HANDLE evs[3];
    for (int i = 0; i < 3; i++) evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(WaitForMultipleObjects(3, evs, FALSE, 10) == WAIT_TIMEOUT, "WFMO wait-any timeout");
    SetEvent(evs[2]);
    CHECK(WaitForMultipleObjects(3, evs, FALSE, 1000) == WAIT_OBJECT_0 + 2, "WFMO wait-any idx 2");
    ResetEvent(evs[2]);

    HANDLE sig_th = CreateThread(NULL, 0, signal_delayed_worker, evs, 0, NULL);
    CHECK(sig_th != NULL, "CreateThread signal_delayed");
    CHECK(WaitForMultipleObjects(3, evs, TRUE, 3000) == WAIT_OBJECT_0, "WFMO wait-all");
    WaitForSingleObject(sig_th, 2000);
    CloseHandle(sig_th);
    for (int i = 0; i < 3; i++) CloseHandle(evs[i]);

    HANDLE mtx = CreateMutexA(NULL, FALSE, NULL);
    CHECK(mtx != NULL, "CreateMutexA");
    HANDLE ab_th = CreateThread(NULL, 0, abandon_mutex_worker, mtx, 0, NULL);
    CHECK(ab_th != NULL, "CreateThread abandon_mutex");
    CHECK(WaitForSingleObject(ab_th, 2000) == WAIT_OBJECT_0, "join abandon_mutex");
    CloseHandle(ab_th);
    CHECK(WaitForSingleObject(mtx, 2000) == WAIT_ABANDONED_0, "abandoned mutex wait");
    CHECK(ReleaseMutex(mtx), "ReleaseMutex after abandon");
    CloseHandle(mtx);
}

/* ---- Part 2: Clock monotonicity & cross-API coherence ---- */
typedef DWORD (WINAPI *pfn_timeGetTime)(void);
static pfn_timeGetTime g_timeGetTime;
static volatile LONG64 g_shared_t64;
static volatile LONG64 g_shared_qpc;
static volatile LONG g_clock_back_t64;
static volatile LONG g_clock_back_qpc;
static volatile LONG g_clock_mismatch;

static DWORD WINAPI clock_stress_worker(void *arg)
{
    (void)arg;
    ULONGLONG prev64 = GetTickCount64();
    DWORD prev32 = GetTickCount();
    LARGE_INTEGER prev_qpc;
    QueryPerformanceCounter(&prev_qpc);

    for (int i = 0; i < 20000; i++) {
        ULONGLONG t64_a = GetTickCount64();
        DWORD t32 = GetTickCount();
        DWORD tgt = g_timeGetTime ? g_timeGetTime() : t32;
        ULONGLONG t64_b = GetTickCount64();
        LARGE_INTEGER qpc;
        QueryPerformanceCounter(&qpc);

        if (t64_a < prev64 || t64_b < t64_a) InterlockedIncrement(&g_clock_back_t64);
        if ((DWORD)(t32 - prev32) >= 0x80000000u) InterlockedIncrement(&g_clock_back_t64);
        if (qpc.QuadPart < prev_qpc.QuadPart) InterlockedIncrement(&g_clock_back_qpc);
        /* GetTickCount() must be bracketed by GetTickCount64() read before & after */
        DWORD span = (DWORD)(t64_b - t64_a);
        if ((DWORD)(t32 - (DWORD)t64_a) > span || (DWORD)(tgt - (DWORD)t64_a) > span)
            InterlockedIncrement(&g_clock_mismatch);

        /* Cross-thread monotonicity check */
        LONG64 seen64 = InterlockedCompareExchange64(&g_shared_t64, 0, 0);
        LONG64 now64 = (LONG64)GetTickCount64();
        if (now64 < seen64) InterlockedIncrement(&g_clock_back_t64);
        while (now64 > seen64) {
            LONG64 was = InterlockedCompareExchange64(&g_shared_t64, now64, seen64);
            if (was == seen64) break;
            seen64 = was;
        }
        LONG64 seen_q = InterlockedCompareExchange64(&g_shared_qpc, 0, 0);
        LARGE_INTEGER q2;
        QueryPerformanceCounter(&q2);
        if (q2.QuadPart < seen_q) InterlockedIncrement(&g_clock_back_qpc);
        while (q2.QuadPart > seen_q) {
            LONG64 was = InterlockedCompareExchange64(&g_shared_qpc, q2.QuadPart, seen_q);
            if (was == seen_q) break;
            seen_q = was;
        }

        prev64 = t64_b;
        prev32 = (DWORD)t64_b;
        prev_qpc = q2;
    }
    return 0;
}

static void test_clock_contracts(void)
{
    HMODULE winmm = LoadLibraryA("winmm.dll");
    if (winmm) g_timeGetTime = (pfn_timeGetTime)(void *)GetProcAddress(winmm, "timeGetTime");
    CHECK(g_timeGetTime != NULL, "winmm!timeGetTime loaded");

    LARGE_INTEGER freq = {0};
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart == 10000000LL, "QPF=%lld", (long long)freq.QuadPart);

    /* Single-thread tight polling loop */
    ULONGLONG p64 = GetTickCount64();
    DWORD p32 = GetTickCount();
    DWORD ptgt = g_timeGetTime ? g_timeGetTime() : p32;
    for (int i = 0; i < 50000; i++) {
        ULONGLONG a64 = GetTickCount64();
        DWORD a32 = GetTickCount();
        DWORD atgt = g_timeGetTime ? g_timeGetTime() : a32;
        ULONGLONG b64 = GetTickCount64();
        if (a64 < p64 || b64 < a64 || (DWORD)(a32 - p32) >= 0x80000000u || (DWORD)(atgt - ptgt) >= 0x80000000u) {
            CHECK(0, "clock went backwards at iter %d", i);
            break;
        }
        DWORD span = (DWORD)(b64 - a64);
        if ((DWORD)(a32 - (DWORD)a64) > span || (DWORD)(atgt - (DWORD)a64) > span) {
            CHECK(0, "GetTickCount/timeGetTime out of [a64,b64] at iter %d", i);
            break;
        }
        p64 = b64;
        p32 = (DWORD)b64;
        ptgt = atgt;
    }

    /* Sleep(50) cross-API wall-clock agreement */
    LARGE_INTEGER q0, q1;
    QueryPerformanceCounter(&q0);
    ULONGLONG t64_0 = GetTickCount64();
    DWORD t32_0 = GetTickCount();
    DWORD tgt_0 = g_timeGetTime ? g_timeGetTime() : t32_0;
    Sleep(50);
    QueryPerformanceCounter(&q1);
    ULONGLONG t64_1 = GetTickCount64();
    DWORD t32_1 = GetTickCount();
    DWORD tgt_1 = g_timeGetTime ? g_timeGetTime() : t32_1;

    LONGLONG dt_qpc_ms = (q1.QuadPart - q0.QuadPart) / 10000LL;
    LONGLONG dt_t64 = (LONGLONG)(t64_1 - t64_0);
    LONGLONG dt_t32 = (LONGLONG)(DWORD)(t32_1 - t32_0);
    LONGLONG dt_tgt = (LONGLONG)(DWORD)(tgt_1 - tgt_0);
    CHECK(dt_qpc_ms >= 40 && dt_qpc_ms <= 500, "Sleep(50) dt_qpc_ms=%lld", (long long)dt_qpc_ms);
    CHECK(llabs(dt_t64 - dt_qpc_ms) <= 5, "dt_t64=%lld vs dt_qpc_ms=%lld", (long long)dt_t64, (long long)dt_qpc_ms);
    CHECK(llabs(dt_t32 - dt_t64) <= 2, "dt_t32=%lld vs dt_t64=%lld", (long long)dt_t32, (long long)dt_t64);
    CHECK(llabs(dt_tgt - dt_t64) <= 2, "dt_tgt=%lld vs dt_t64=%lld", (long long)dt_tgt, (long long)dt_t64);

    /* Multi-thread monotonicity stress */
    g_shared_t64 = (LONG64)GetTickCount64();
    LARGE_INTEGER qinit;
    QueryPerformanceCounter(&qinit);
    g_shared_qpc = qinit.QuadPart;
    g_clock_back_t64 = 0;
    g_clock_back_qpc = 0;
    g_clock_mismatch = 0;
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, clock_stress_worker, NULL, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 3000) == WAIT_OBJECT_0, "join clock workers");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_clock_back_t64 == 0, "GetTickCount* went back %ld times", (long)g_clock_back_t64);
    CHECK(g_clock_back_qpc == 0, "QPC went back %ld times", (long)g_clock_back_qpc);
    CHECK(g_clock_mismatch == 0, "GetTickCount*/timeGetTime mismatch %ld times", (long)g_clock_mismatch);
}

/* ---- Part 3: VirtualAlloc MEM_COMMIT / MEM_DECOMMIT & VirtualAlloc2 lifecycle ---- */
static BYTE *volatile g_fault_addr;
static volatile LONG g_fault_count;

static LONG CALLBACK skip_read_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION ||
        (BYTE *)e->ExceptionRecord->ExceptionInformation[1] != g_fault_addr)
        return EXCEPTION_CONTINUE_SEARCH;
    g_fault_count++;
#ifdef _WIN64
    e->ContextRecord->Rip += 2;
#else
    e->ContextRecord->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* 2-byte instruction on both x64 and i386: mov al, [rcx/ecx] */
static __declspec(noinline) BYTE load_byte_2b(const BYTE *p)
{
    BYTE v = 0;
    __asm__ volatile(".byte 0x8a, 0x01" : "=a"(v) : "c"(p) : "memory");
    return v;
}

typedef PVOID (WINAPI *pfn_VirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);

static void test_vm_commit_contracts(void)
{
    const SIZE_T arena_sz = 4u << 20;
    BYTE *arena = (BYTE *)VirtualAlloc(NULL, arena_sz, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(arena != NULL, "VirtualAlloc MEM_RESERVE 4 MiB");
    if (!arena) return;

    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(arena, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_RESERVE,
          "initial state=0x%lx", (unsigned long)mbi.State);

    static const DWORD prots[3] = { PAGE_READWRITE, PAGE_EXECUTE_READWRITE, PAGE_READONLY };
    static const SIZE_T sizes[4] = { 0x1000, 0x2000, 0x4000, 0x8000 };

    for (int i = 0; i < 4000; i++) {
        SIZE_T sz = sizes[i & 3];
        SIZE_T slot = (SIZE_T)(i & 63) * 0x10000u; /* 64 x 64 KiB slots = 4 MiB */
        BYTE *p = arena + slot;
        DWORD prot = prots[i % 3];

        void *r = VirtualAlloc(p, sz, MEM_COMMIT, prot);
        if (r != p) {
            CHECK(0, "VirtualAlloc MEM_COMMIT iter %d failed r=%p p=%p", i, r, p);
            break;
        }
        /* Must be zero-filled on fresh commit and after decommit+recommit */
        if (p[0] != 0 || p[sz - 1] != 0) {
            CHECK(0, "non-zero recommit iter %d: %02x %02x", i, p[0], p[sz - 1]);
            break;
        }
        if (prot != PAGE_READONLY) {
            p[0] = (BYTE)(0xA5 ^ i);
            p[sz - 1] = (BYTE)(0x5A ^ i);
        }
        if ((i & 511) == 0) {
            CHECK(VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi &&
                  mbi.State == MEM_COMMIT && mbi.Protect == prot,
                  "VQ committed iter %d state=0x%lx prot=0x%lx", i, (unsigned long)mbi.State, (unsigned long)mbi.Protect);
        }
        if (!VirtualFree(p, sz, MEM_DECOMMIT)) {
            CHECK(0, "VirtualFree MEM_DECOMMIT iter %d failed", i);
            break;
        }
        if ((i & 511) == 0) {
            CHECK(VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_RESERVE,
                  "VQ decommitted iter %d state=0x%lx", i, (unsigned long)mbi.State);
        }
    }

    /* Decommitted page MUST still fault with STATUS_ACCESS_VIOLATION */
    void *veh = AddVectoredExceptionHandler(1, skip_read_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    BYTE *probe = arena + 0x10000;
    CHECK(VirtualAlloc(probe, 0x1000, MEM_COMMIT, PAGE_READWRITE) == probe, "commit probe");
    probe[0] = 0x77;
    CHECK(VirtualFree(probe, 0x1000, MEM_DECOMMIT), "decommit probe");
    g_fault_addr = probe;
    g_fault_count = 0;
    (void)load_byte_2b(probe);
    CHECK(g_fault_count == 1, "decommitted read fault_count=%ld", (long)g_fault_count);
    /* Recommit must succeed and be zero-filled */
    CHECK(VirtualAlloc(probe, 0x1000, MEM_COMMIT, PAGE_READWRITE) == probe, "recommit probe");
    CHECK(probe[0] == 0, "recommit probe[0]=0x%02x", probe[0]);
    RemoveVectoredExceptionHandler(veh);

    /* VirtualAlloc2 MEM_COMMIT fast-path check */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pfn_VirtualAlloc2 va2 = kb ? (pfn_VirtualAlloc2)(void *)GetProcAddress(kb, "VirtualAlloc2") : NULL;
    if (va2) {
        BYTE *a2 = (BYTE *)va2(GetCurrentProcess(), NULL, 0x40000, MEM_RESERVE, PAGE_NOACCESS, NULL, 0);
        CHECK(a2 != NULL, "VirtualAlloc2 MEM_RESERVE");
        if (a2) {
            for (int i = 0; i < 64; i++) {
                BYTE *q = a2 + (SIZE_T)(i & 15) * 0x4000u;
                void *r = va2(GetCurrentProcess(), q, 0x2000, MEM_COMMIT, PAGE_READWRITE, NULL, 0);
                if (r != q || q[0] != 0) { CHECK(0, "VirtualAlloc2 commit iter %d", i); break; }
                q[0] = (BYTE)(i + 1);
                if (!VirtualFree(q, 0x2000, MEM_DECOMMIT)) { CHECK(0, "VirtualAlloc2 decommit %d", i); break; }
            }
            CHECK(VirtualFree(a2, 0, MEM_RELEASE), "VirtualFree a2");
        }
    }

    CHECK(VirtualFree(arena, 0, MEM_RELEASE), "VirtualFree MEM_RELEASE arena");
    CHECK(VirtualQuery(arena, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE,
          "VQ after release state=0x%lx", (unsigned long)mbi.State);
}

/* ---- Part 4: Hang mode for external SIGINT / SIGTERM stack-dump test ---- */
static DWORD WINAPI hang_worker(void *arg)
{
    WaitForSingleObject((HANDLE)arg, INFINITE);
    return 0;
}

static int run_hang_mode(const char *ready_path)
{
    /* Match GUI/game process (no console) so external SIGINT triggers ctrl_default_end -> stack dump. */
    FreeConsole();
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, hang_worker, ev, 0, NULL);
    if (!ev || !th) return 2;
    HANDLE f = CreateFileA(ready_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    WaitForSingleObject(ev, INFINITE);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "hang"))
        return run_hang_mode(argv[2]);

    test_sync_contracts();
    test_clock_contracts();
    test_vm_commit_contracts();

    if (fails) {
        printf("TEST_DAYZ_PERF_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_DAYZ_PERF_1440 OK\n");
    return 0;
}
