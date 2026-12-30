/* Regression test for Bug Hunt 46 P1 sync/spin/APC & GDI fast-lock fixes:
 *  - H46-POE2-02 + H46-SPN-01 + H46-SPN-03 (src/sync.cpp): gradual miss decay
 *    (if (m) m-- on hit, capped at 3, n>>1 / n>>2 / 15-of-16 skip with n>>2 probe,
 *    keeping shifted n >= 1) in cv_sleep_slow / spin_for_change (CV + WaitOnAddress),
 *    wait_core (WFSO/WFMO), cs_enter_slow, srw_acquire_excl_slow, srw_acquire_shared_slow.
 *  - H46-APC-02 (src/sync.cpp): timer_apc_run delivery-time tt_code_callable guard
 *    when waitable timer APC stub is VirtualFree'd, PAGE_NOACCESS, or PAGE_READWRITE
 *    before alertable wait (no crash, clean cleanup including orphan timer).
 *  - H46-APC-07 (src/sync.cpp): trailing __atomic_signal_fence after tt_blocked_futex
 *    restore in cs_enter_slow and RtlpWaitForCriticalSection.
 *  - H46-SPN-04 (src/gdi_internal.h): gdi_obj_fast_lock TTAS + bounded spin + futex
 *    backoff under contended GDI object operations.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef BOOL (WINAPI *pfn_WaitOnAddress)(volatile void *, void *, SIZE_T, DWORD);
typedef void (WINAPI *pfn_WakeByAddressSingle)(void *);
typedef void (WINAPI *pfn_WakeByAddressAll)(void *);

static void *alloc_timer_apc_stub(void)
{
    unsigned char *p = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) return NULL;
#if defined(__x86_64__) || defined(_M_X64)
    p[0] = 0xC3; /* ret */
#else
    /* PTIMERAPCROUTINE is __stdcall with 3 args (12 bytes) */
    p[0] = 0xC2; /* ret 12 */
    p[1] = 0x0C;
    p[2] = 0x00;
#endif
    FlushInstructionCache(GetCurrentProcess(), p, 16);
    return p;
}

/* ---------------- 1. Contended CV & WaitOnAddress (H46-POE2-02) ---------------- */

struct cv_state {
    CRITICAL_SECTION cs;
    SRWLOCK srw;
    CONDITION_VARIABLE cv_cs;
    CONDITION_VARIABLE cv_srw;
    LONG queue_items;
    LONG consumed;
    LONG done;
    LONG srw_phase;
    LONG srw_woke;
};

static DWORD WINAPI cv_cs_worker(LPVOID param)
{
    struct cv_state *s = (struct cv_state *)param;
    /* Drive adaptive spin_misses past 3 via short timeouts -> skip 15/16 + probe */
    EnterCriticalSection(&s->cs);
    for (int i = 0; i < 20; i++) {
        BOOL ok = SleepConditionVariableCS(&s->cv_cs, &s->cs, 1);
        if (ok) break;
    }
    for (;;) {
        while (s->queue_items == 0 && !s->done) {
            SleepConditionVariableCS(&s->cv_cs, &s->cs, 50);
        }
        if (s->queue_items > 0) {
            s->queue_items--;
            s->consumed++;
            continue;
        }
        if (s->done) break;
    }
    LeaveCriticalSection(&s->cs);
    return 0;
}

static DWORD WINAPI cv_srw_worker(LPVOID param)
{
    struct cv_state *s = (struct cv_state *)param;
    AcquireSRWLockShared(&s->srw);
    for (int i = 0; i < 18 && s->srw_phase == 0; i++) {
        SleepConditionVariableSRW(&s->cv_srw, &s->srw, 1, CONDITION_VARIABLE_LOCKMODE_SHARED);
    }
    while (s->srw_phase == 0) {
        SleepConditionVariableSRW(&s->cv_srw, &s->srw, 50, CONDITION_VARIABLE_LOCKMODE_SHARED);
    }
    ReleaseSRWLockShared(&s->srw);
    InterlockedIncrement(&s->srw_woke);
    return 0;
}

static void test_cv_and_wait_on_address(void)
{
    struct cv_state s;
    memset(&s, 0, sizeof s);
    InitializeCriticalSection(&s.cs);
    InitializeSRWLock(&s.srw);
    InitializeConditionVariable(&s.cv_cs);
    InitializeConditionVariable(&s.cv_srw);

    const int N = 6;
    HANDLE th[6];
    for (int i = 0; i < N; i++) {
        th[i] = CreateThread(NULL, 0, cv_cs_worker, &s, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread cv_cs_worker[%d]", i);
    }
    Sleep(35); /* let workers enter timeout backoff */
    const int TOTAL = 300;
    for (int i = 0; i < TOTAL; i++) {
        EnterCriticalSection(&s.cs);
        s.queue_items++;
        LeaveCriticalSection(&s.cs);
        if ((i & 7) == 0) WakeAllConditionVariable(&s.cv_cs);
        else WakeConditionVariable(&s.cv_cs);
        if ((i & 31) == 31) Sleep(1);
    }
    EnterCriticalSection(&s.cs);
    s.done = 1;
    LeaveCriticalSection(&s.cs);
    WakeAllConditionVariable(&s.cv_cs);
    DWORD wr = WaitForMultipleObjects(N, th, TRUE, 10000);
    CHECK(wr == WAIT_OBJECT_0, "cv_cs workers wait wr=%lu", (unsigned long)wr);
    for (int i = 0; i < N; i++) CloseHandle(th[i]);
    CHECK(s.consumed == TOTAL, "cv_cs consumed=%ld expected=%d", (long)s.consumed, TOTAL);

    /* Shared SRW CV wake */
    for (int i = 0; i < N; i++) {
        th[i] = CreateThread(NULL, 0, cv_srw_worker, &s, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread cv_srw_worker[%d]", i);
    }
    Sleep(30);
    AcquireSRWLockExclusive(&s.srw);
    s.srw_phase = 1;
    ReleaseSRWLockExclusive(&s.srw);
    WakeAllConditionVariable(&s.cv_srw);
    wr = WaitForMultipleObjects(N, th, TRUE, 10000);
    CHECK(wr == WAIT_OBJECT_0, "cv_srw workers wait wr=%lu", (unsigned long)wr);
    for (int i = 0; i < N; i++) CloseHandle(th[i]);
    CHECK(s.srw_woke == N, "cv_srw woke=%ld expected=%d", (long)s.srw_woke, N);

    DeleteCriticalSection(&s.cs);

    /* WaitOnAddress / WakeByAddressSingle adaptive backoff + wakeup */
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    pfn_WaitOnAddress pWaitOnAddress = kb ? (pfn_WaitOnAddress)(void *)GetProcAddress(kb, "WaitOnAddress") : NULL;
    pfn_WakeByAddressSingle pWakeSingle = kb ? (pfn_WakeByAddressSingle)(void *)GetProcAddress(kb, "WakeByAddressSingle") : NULL;
    if (pWaitOnAddress && pWakeSingle) {
        volatile DWORD word = 1;
        DWORD cmp = 1;
        for (int i = 0; i < 20; i++) {
            SetLastError(0);
            BOOL ok = pWaitOnAddress(&word, &cmp, sizeof(word), 1);
            CHECK(!ok && GetLastError() == ERROR_TIMEOUT, "WaitOnAddress timeout[%d] ok=%d", i, ok);
        }
        word = 2;
        CHECK(pWaitOnAddress(&word, &cmp, sizeof(word), 1000), "WaitOnAddress immediate mismatch");
    }
}

/* ---------------- 2. Contended WFSO/WFMO (H46-SPN-01) ---------------- */

struct wait_ctx {
    HANDLE ev;
    HANDLE sem;
    HANDLE mtx;
    HANDLE stop;
    volatile LONG ev_hits;
    volatile LONG sem_hits;
    volatile LONG mtx_hits;
};

static DWORD WINAPI wait_core_worker(LPVOID param)
{
    struct wait_ctx *c = (struct wait_ctx *)param;
    /* Drive obj_spin_misses past 3 -> skip 15/16 + n>>2 probe */
    for (int i = 0; i < 20; i++) {
        DWORD r = WaitForSingleObject(c->ev, 1);
        if (r == WAIT_OBJECT_0) { InterlockedIncrement(&c->ev_hits); break; }
    }
    HANDLE hs[2] = { c->ev, c->stop };
    for (;;) {
        DWORD r = WaitForMultipleObjects(2, hs, FALSE, 50);
        if (r == WAIT_OBJECT_0) {
            InterlockedIncrement(&c->ev_hits);
        } else if (r == WAIT_OBJECT_0 + 1) {
            break;
        }
        if (WaitForSingleObject(c->sem, 0) == WAIT_OBJECT_0) {
            InterlockedIncrement(&c->sem_hits);
        }
        if (WaitForSingleObject(c->mtx, 20) == WAIT_OBJECT_0) {
            InterlockedIncrement(&c->mtx_hits);
            ReleaseMutex(c->mtx);
        }
    }
    return 0;
}

static void test_wait_core_contention(void)
{
    struct wait_ctx c;
    memset(&c, 0, sizeof c);
    c.ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    c.sem = CreateSemaphoreW(NULL, 0, 1000, NULL);
    c.mtx = CreateMutexW(NULL, FALSE, NULL);
    c.stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(c.ev && c.sem && c.mtx && c.stop, "create sync objects");
    if (!c.ev || !c.sem || !c.mtx || !c.stop) return;

    const int N = 6;
    HANDLE th[6];
    for (int i = 0; i < N; i++) {
        th[i] = CreateThread(NULL, 0, wait_core_worker, &c, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread wait_core_worker[%d]", i);
    }
    Sleep(35);
    const int SIGNALS = 120;
    for (int i = 0; i < SIGNALS; i++) {
        SetEvent(c.ev);
        if ((i & 3) == 0) ReleaseSemaphore(c.sem, 1, NULL);
        if ((i & 15) == 15) Sleep(1);
    }
    Sleep(20);
    SetEvent(c.stop);
    DWORD wr = WaitForMultipleObjects(N, th, TRUE, 10000);
    CHECK(wr == WAIT_OBJECT_0, "wait_core workers wr=%lu", (unsigned long)wr);
    for (int i = 0; i < N; i++) CloseHandle(th[i]);
    CHECK(c.ev_hits > 0 && c.mtx_hits > 0, "wait_core hits ev=%ld sem=%ld mtx=%ld",
          (long)c.ev_hits, (long)c.sem_hits, (long)c.mtx_hits);
    CloseHandle(c.ev);
    CloseHandle(c.sem);
    CloseHandle(c.mtx);
    CloseHandle(c.stop);
}

/* ---------------- 3. Contended CS & SRWLOCK (H46-SPN-03 + H46-APC-07) ---------------- */

struct cs_srw_ctx {
    CRITICAL_SECTION cs_def;
    CRITICAL_SECTION cs_zero;
    CRITICAL_SECTION cs_one;
    SRWLOCK srw;
    LONG cs_sum;
    LONG srw_writers_active;
    LONG srw_readers_active;
    LONG srw_violations;
    LONG srw_writes;
    LONG srw_reads;
};

static DWORD WINAPI cs_worker(LPVOID param)
{
    struct cs_srw_ctx *c = (struct cs_srw_ctx *)param;
    for (int i = 0; i < 400; i++) {
        CRITICAL_SECTION *cs = (i % 3 == 0) ? &c->cs_def : (i % 3 == 1) ? &c->cs_zero : &c->cs_one;
        EnterCriticalSection(cs);
        c->cs_sum++;
        if ((i & 63) == 63) Sleep(1); /* force spin misses + futex sleep path */
        LeaveCriticalSection(cs);
    }
    return 0;
}

static DWORD WINAPI srw_writer(LPVOID param)
{
    struct cs_srw_ctx *c = (struct cs_srw_ctx *)param;
    for (int i = 0; i < 200; i++) {
        AcquireSRWLockExclusive(&c->srw);
        LONG wa = InterlockedIncrement(&c->srw_writers_active);
        LONG ra = InterlockedCompareExchange(&c->srw_readers_active, 0, 0);
        if (wa != 1 || ra != 0) InterlockedIncrement(&c->srw_violations);
        c->srw_writes++;
        if ((i & 31) == 31) Sleep(1);
        InterlockedDecrement(&c->srw_writers_active);
        ReleaseSRWLockExclusive(&c->srw);
    }
    return 0;
}

static DWORD WINAPI srw_reader(LPVOID param)
{
    struct cs_srw_ctx *c = (struct cs_srw_ctx *)param;
    for (int i = 0; i < 400; i++) {
        AcquireSRWLockShared(&c->srw);
        InterlockedIncrement(&c->srw_readers_active);
        LONG wa = InterlockedCompareExchange(&c->srw_writers_active, 0, 0);
        if (wa != 0) InterlockedIncrement(&c->srw_violations);
        if ((i & 63) == 63) Sleep(1);
        InterlockedIncrement(&c->srw_reads);
        InterlockedDecrement(&c->srw_readers_active);
        ReleaseSRWLockShared(&c->srw);
    }
    return 0;
}

static void test_cs_and_srw_contention(void)
{
    struct cs_srw_ctx c;
    memset(&c, 0, sizeof c);
    InitializeCriticalSection(&c.cs_def);
    InitializeCriticalSectionAndSpinCount(&c.cs_zero, 0);
    InitializeCriticalSectionAndSpinCount(&c.cs_one, 1);
    InitializeSRWLock(&c.srw);

    const int NCS = 8;
    HANDLE cs_th[8];
    for (int i = 0; i < NCS; i++) {
        cs_th[i] = CreateThread(NULL, 0, cs_worker, &c, 0, NULL);
        CHECK(cs_th[i] != NULL, "CreateThread cs_worker[%d]", i);
    }
    DWORD wr = WaitForMultipleObjects(NCS, cs_th, TRUE, 15000);
    CHECK(wr == WAIT_OBJECT_0, "cs_worker wait wr=%lu", (unsigned long)wr);
    for (int i = 0; i < NCS; i++) CloseHandle(cs_th[i]);
    CHECK(c.cs_sum == NCS * 400, "cs_sum=%ld expected=%d", (long)c.cs_sum, NCS * 400);

    const int NW = 4, NR = 6;
    HANDLE srw_th[10];
    for (int i = 0; i < NW; i++) srw_th[i] = CreateThread(NULL, 0, srw_writer, &c, 0, NULL);
    for (int i = 0; i < NR; i++) srw_th[NW + i] = CreateThread(NULL, 0, srw_reader, &c, 0, NULL);
    wr = WaitForMultipleObjects(NW + NR, srw_th, TRUE, 15000);
    CHECK(wr == WAIT_OBJECT_0, "srw workers wait wr=%lu", (unsigned long)wr);
    for (int i = 0; i < NW + NR; i++) CloseHandle(srw_th[i]);
    CHECK(c.srw_violations == 0, "srw mutual exclusion violations=%ld", (long)c.srw_violations);
    CHECK(c.srw_writes == NW * 200, "srw_writes=%ld expected=%d", (long)c.srw_writes, NW * 200);
    CHECK(c.srw_reads == NR * 400, "srw_reads=%ld expected=%d", (long)c.srw_reads, NR * 400);

    DeleteCriticalSection(&c.cs_def);
    DeleteCriticalSection(&c.cs_zero);
    DeleteCriticalSection(&c.cs_one);
}

/* ---------------- 4. Waitable Timer APC tt_code_callable Guard (H46-APC-02) ---------------- */

static volatile LONG g_timer_apc_hits = 0;
static void CALLBACK valid_timer_apc(LPVOID arg, DWORD low, DWORD high)
{
    (void)low;
    (void)high;
    if (arg == (LPVOID)(ULONG_PTR)0x4602u)
        InterlockedIncrement(&g_timer_apc_hits);
}

static void test_timer_apc_code_callable(void)
{
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(tm != NULL, "CreateWaitableTimerW");
    if (!tm) return;

    LARGE_INTEGER due;
    due.QuadPart = -10000LL; /* 1 ms */

    /* 4a. Baseline valid callback fires */
    g_timer_apc_hits = 0;
    CHECK(SetWaitableTimer(tm, &due, 0, valid_timer_apc, (LPVOID)(ULONG_PTR)0x4602u, FALSE),
          "SetWaitableTimer valid");
    DWORD r = SleepEx(2000, TRUE);
    CHECK(r == WAIT_IO_COMPLETION && g_timer_apc_hits == 1,
          "valid timer APC r=%lu hits=%ld", (unsigned long)r, (long)g_timer_apc_hits);

    /* 4b. VirtualFree'd callback page before alertable wait */
    void *stub_free = alloc_timer_apc_stub();
    CHECK(stub_free != NULL, "alloc stub_free");
    if (stub_free) {
        due.QuadPart = -10000LL;
        CHECK(SetWaitableTimer(tm, &due, 0, (PTIMERAPCROUTINE)stub_free, NULL, FALSE),
              "SetWaitableTimer stub_free");
        CHECK(VirtualFree(stub_free, 0, MEM_RELEASE), "VirtualFree stub_free");
        Sleep(15); /* let timer expire and queue APC */
        r = SleepEx(2000, TRUE);
        CHECK(r == WAIT_IO_COMPLETION, "VirtualFree timer APC SleepEx r=%lu", (unsigned long)r);
    }

    /* 4c. PAGE_NOACCESS callback page before alertable wait */
    void *stub_na = alloc_timer_apc_stub();
    CHECK(stub_na != NULL, "alloc stub_na");
    if (stub_na) {
        DWORD oldp = 0;
        due.QuadPart = -10000LL;
        CHECK(SetWaitableTimer(tm, &due, 0, (PTIMERAPCROUTINE)stub_na, NULL, FALSE),
              "SetWaitableTimer stub_na");
        CHECK(VirtualProtect(stub_na, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
        Sleep(15);
        r = SleepEx(2000, TRUE);
        CHECK(r == WAIT_IO_COMPLETION, "PAGE_NOACCESS timer APC SleepEx r=%lu", (unsigned long)r);
        VirtualFree(stub_na, 0, MEM_RELEASE);
    }

    /* 4d. PAGE_READWRITE (non-executable) callback page before alertable wait */
    void *stub_rw = alloc_timer_apc_stub();
    CHECK(stub_rw != NULL, "alloc stub_rw");
    if (stub_rw) {
        DWORD oldp = 0;
        due.QuadPart = -10000LL;
        CHECK(SetWaitableTimer(tm, &due, 0, (PTIMERAPCROUTINE)stub_rw, NULL, FALSE),
              "SetWaitableTimer stub_rw");
        CHECK(VirtualProtect(stub_rw, 4096, PAGE_READWRITE, &oldp), "VirtualProtect PAGE_READWRITE");
        Sleep(15);
        r = SleepEx(2000, TRUE);
        CHECK(r == WAIT_IO_COMPLETION, "PAGE_READWRITE timer APC SleepEx r=%lu", (unsigned long)r);
        VirtualFree(stub_rw, 0, MEM_RELEASE);
    }

    /* 4e. Orphan timer (CloseHandle after firing, before SleepEx) with VirtualFree'd callback */
    void *stub_orphan = alloc_timer_apc_stub();
    CHECK(stub_orphan != NULL, "alloc stub_orphan");
    if (stub_orphan) {
        due.QuadPart = -10000LL;
        CHECK(SetWaitableTimer(tm, &due, 0, (PTIMERAPCROUTINE)stub_orphan, NULL, FALSE),
              "SetWaitableTimer orphan");
        Sleep(15);
        CloseHandle(tm);
        tm = NULL;
        CHECK(VirtualFree(stub_orphan, 0, MEM_RELEASE), "VirtualFree stub_orphan");
        r = SleepEx(2000, TRUE);
        CHECK(r == WAIT_IO_COMPLETION, "orphan timer APC SleepEx r=%lu", (unsigned long)r);
    }
    if (tm) CloseHandle(tm);
}

/* ---------------- 5. Contended GDI Object Operations (H46-SPN-04) ---------------- */

struct gdi_ctx {
    HDC shared_dc;
    HBITMAP bmp_a;
    HBITMAP bmp_b;
    volatile LONG ops;
    volatile LONG errors;
};

static DWORD WINAPI gdi_contend_worker(LPVOID param)
{
    struct gdi_ctx *g = (struct gdi_ctx *)param;
    SIZE sz;
    TEXTMETRICW tm;
    SIZE vp;
    for (int i = 0; i < 300; i++) {
        /* Contends on shared_dc->fast_mu via dc_shared_reader (gdi_obj_fast_lock) */
        int ce = GetTextCharacterExtra(g->shared_dc);
        if (ce == (int)0x80000000) InterlockedIncrement(&g->errors);
        if (!GetViewportExtEx(g->shared_dc, &vp)) InterlockedIncrement(&g->errors);

        /* Contends on shared_dc->fast_mu via text_shared (gdi_obj_fast_trylock) */
        if (!GetTextMetricsW(g->shared_dc, &tm)) InterlockedIncrement(&g->errors);
        if (!GetTextExtentPoint32W(g->shared_dc, L"TitaniaSpinLockTest", 19, &sz))
            InterlockedIncrement(&g->errors);

        /* Contends on shared_dc->fast_mu via select_bitmap_shared + create/delete memDC pool */
        if ((i & 3) == 0) {
            HDC loc = CreateCompatibleDC(NULL);
            if (!loc) {
                InterlockedIncrement(&g->errors);
            } else {
                GetTextCharacterExtra(loc);
                DeleteDC(loc);
            }
        }
        if ((i & 7) == 0) {
            HBRUSH br = CreateSolidBrush(RGB(i & 255, 64, 128));
            if (br) DeleteObject(br);
        }
        if ((i & 15) == 0) {
            HGDIOBJ prev = SelectObject(g->shared_dc, (i & 16) ? g->bmp_a : g->bmp_b);
            if (prev) SelectObject(g->shared_dc, prev);
        }
        InterlockedIncrement(&g->ops);
    }
    return 0;
}

static void test_gdi_fast_lock_contention(void)
{
    struct gdi_ctx g;
    memset(&g, 0, sizeof g);
    g.shared_dc = CreateCompatibleDC(NULL);
    g.bmp_a = CreateCompatibleBitmap(g.shared_dc, 16, 16);
    g.bmp_b = CreateCompatibleBitmap(g.shared_dc, 16, 16);
    CHECK(g.shared_dc && g.bmp_a && g.bmp_b, "create GDI shared test objects");
    if (!g.shared_dc || !g.bmp_a || !g.bmp_b) return;

    /* Realize font once so text_shared hits the fast_mu path under contention */
    TEXTMETRICW tm;
    CHECK(GetTextMetricsW(g.shared_dc, &tm), "prime GetTextMetricsW");

    const int N = 8;
    HANDLE th[8];
    for (int i = 0; i < N; i++) {
        th[i] = CreateThread(NULL, 0, gdi_contend_worker, &g, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread gdi_contend_worker[%d]", i);
    }
    DWORD wr = WaitForMultipleObjects(N, th, TRUE, 15000);
    CHECK(wr == WAIT_OBJECT_0, "gdi_contend_worker wait wr=%lu", (unsigned long)wr);
    for (int i = 0; i < N; i++) CloseHandle(th[i]);
    CHECK(g.ops == N * 300 && g.errors == 0, "gdi ops=%ld errors=%ld", (long)g.ops, (long)g.errors);

    DeleteObject(g.bmp_a);
    DeleteObject(g.bmp_b);
    DeleteDC(g.shared_dc);
}

int main(void)
{
    test_cv_and_wait_on_address();
    test_wait_core_contention();
    test_cs_and_srw_contention();
    test_timer_apc_code_callable();
    test_gdi_fast_lock_contention();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H46_P1_SPN01_03_SYNC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P1_SPN01_03_SYNC_1440 OK\n");
    return 0;
}
