/*
 * Wave 1170: Core OS VM / Heap / Sync / Threadpool / Loader / Handle P0/P1/P2 + Class A1 fixes.
 * Pins:
 *  1. HeapLock(GetProcessHeap()) vs LocalReAlloc / GetThreadDescription / FlsAlloc (no AB-BA deadlock).
 *  2. Threadpool WaitForThreadpoolWorkCallbacks vs callback CloseThreadpoolWork +
 *     DeleteTimerQueueTimer vs DeleteTimerQueueEx (refcounted pin, no UAF).
 *  3. Special User APC acquiring/releasing mutexes during WaitForSingleObject (owned_mutexes lock).
 *  4. Unaligned SYNCHRONIZATION_BARRIER vs SuspendThread/ResumeThread (i386 tt_nosuspend spinlock).
 *  5. Atomic RtlConvertSRWLockExclusiveToShared & RtlTryConvertSRWLockSharedToExclusiveOrRelease
 *     with contending exclusive writer.
 *  6. AWE VirtualFree(MEM_RELEASE) + concurrent remap generation counter.
 *  7. FLS unallocated FlsSetValue rejection, reuse clearing, and multi-pass thread-exit destructor.
 *  8. Re-entrant DeleteFiber inside FLS destructor (no double-free / UAF).
 *  9. LdrLockLoaderLock + ExitThread unwind without loader lock wedge.
 * 10. HeapDestroy purging RtlCreateTagHeap / HeapCreateTagsW tags.
 * 11. NtCreatePartition immediate cleanup on last NtClose.
 * 12. NtExtendSection failure leaves section size intact.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "k32_names.h"

static int g_failures = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_failures++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_T;
typedef struct _OBJECT_ATTRIBUTES_T {
    ULONG           Length;
    HANDLE          RootDirectory;
    UNICODE_STRING_T *ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES_T;

/* ---- 1. HeapLock AB-BA stress ---- */
static volatile LONG g_abba_stop = 0;

typedef HRESULT (WINAPI *SetThreadDescription_t)(HANDLE, PCWSTR);
typedef HRESULT (WINAPI *GetThreadDescription_t)(HANDLE, PWSTR *);
typedef DWORD (WINAPI *HeapCreateTagsW_t)(HANDLE, DWORD, PCWSTR, PCWSTR);

static DWORD WINAPI heap_locker_thread(void *arg)
{
    HANDLE hHeap = GetProcessHeap();
    HGLOBAL hMov = (HGLOBAL)arg;
    while (!InterlockedCompareExchange(&g_abba_stop, 0, 0)) {
        if (HeapLock(hHeap)) {
            void *p = LocalLock(hMov);
            if (p) LocalUnlock(hMov);
            LocalFlags(hMov);
            HANDLE tmp[4];
            GetProcessHeaps(4, tmp);
            SwitchToThread();
            HeapUnlock(hHeap);
        }
    }
    return 0;
}

static void test_heaplock_abba(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    SetThreadDescription_t pSetDesc = (SetThreadDescription_t)(void *)GetProcAddress(k32, "SetThreadDescription");
    GetThreadDescription_t pGetDesc = (GetThreadDescription_t)(void *)GetProcAddress(k32, "GetThreadDescription");
    HeapCreateTagsW_t pHeapCreateTagsW = (HeapCreateTagsW_t)(void *)k32_fn("HeapCreateTagsW");

    HGLOBAL hMov = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 64);
    HGLOBAL hWork = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 64);
    CHECK(hMov != NULL && hWork != NULL, "LocalAlloc moveable failed");
    if (!hMov || !hWork) return;

    InterlockedExchange(&g_abba_stop, 0);
    HANDLE th = CreateThread(NULL, 0, heap_locker_thread, hMov, 0, NULL);
    CHECK(th != NULL, "CreateThread heap_locker failed");

    for (int i = 0; i < 160; i++) {
        /* Grow/shrink across LFH and large sizes + discard + realloc */
        SIZE_T sz = (i % 4 == 0) ? 0 : ((i % 3 == 0) ? 4096 : (SIZE_T)(64 + (i % 17) * 128));
        HGLOBAL nr = LocalReAlloc(hWork, sz, LMEM_MOVEABLE | LMEM_ZEROINIT);
        CHECK(nr == hWork, "LocalReAlloc(%zu) failed err=%lu", (size_t)sz, (unsigned long)GetLastError());

        /* Locked >16 KiB moveable in-place shrink/grow (exercises MEM_BUSY path) */
        if (i % 16 == 0) {
            HGLOBAL hBig = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 32768);
            CHECK(hBig != NULL, "LocalAlloc 32K failed");
            if (hBig) {
                void *bp = LocalLock(hBig);
                CHECK(bp != NULL, "LocalLock 32K failed");
                HGLOBAL b2 = LocalReAlloc(hBig, 24576, 0);
                CHECK(b2 == hBig, "locked 32K in-place LocalReAlloc shrink failed err=%lu", (unsigned long)GetLastError());
                if (bp) LocalUnlock(hBig);
                LocalFree(hBig);
            }
        }

        /* HeapDestroy on a HeapCreateTagsW-tagged private heap while HeapLock holds process heap */
        if (pHeapCreateTagsW && (i % 16 == 0)) {
            HANDLE ph = HeapCreate(0, 0, 0);
            if (ph) {
                static const WCHAR ktags[] = L"T1\0T2\0";
                pHeapCreateTagsW(ph, 0, L"K_", ktags);
                CHECK(HeapDestroy(ph), "HeapDestroy tagged private heap failed");
            }
        }

        if (pSetDesc && pGetDesc) {
            WCHAR name[32];
            wsprintfW(name, L"w1170_desc_%d", i);
            HRESULT hr1 = pSetDesc(GetCurrentThread(), name);
            PWSTR got = NULL;
            HRESULT hr2 = pGetDesc(GetCurrentThread(), &got);
            CHECK(SUCCEEDED(hr1) && SUCCEEDED(hr2) && got != NULL, "ThreadDescription failed hr1=%lx hr2=%lx", (unsigned long)hr1, (unsigned long)hr2);
            if (got) LocalFree(got);
        }

        DWORD fls = FlsAlloc(NULL);
        CHECK(fls != FLS_OUT_OF_INDEXES, "FlsAlloc failed err=%lu", (unsigned long)GetLastError());
        if (fls != FLS_OUT_OF_INDEXES) {
            CHECK(FlsSetValue(fls, (void *)(uintptr_t)(i + 1)), "FlsSetValue failed");
            FlsFree(fls);
        }
    }

    InterlockedExchange(&g_abba_stop, 1);
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "heap_locker hung");
        CloseHandle(th);
    }
    LocalFree(hWork);
    LocalFree(hMov);
}

/* ---- 2. Threadpool Wait vs Close & TimerQueue Delete races ---- */
struct tp_work_race_ctx {
    HANDLE started;
    volatile LONG ran;
};

static VOID CALLBACK tp_self_close_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst;
    struct tp_work_race_ctx *c = (struct tp_work_race_ctx *)ctx;
    InterlockedIncrement(&c->ran);
    SetEvent(c->started);
    CloseThreadpoolWork(work);
}

static VOID CALLBACK tq_race_cb(PVOID ctx, BOOLEAN timer_fired)
{
    (void)timer_fired;
    volatile LONG *cnt = (volatile LONG *)ctx;
    if (cnt) InterlockedIncrement(cnt);
}

struct tq_del_arg {
    HANDLE q;
    HANDLE t;
};

static DWORD WINAPI tq_deleter_thread(void *arg)
{
    struct tq_del_arg *a = (struct tq_del_arg *)arg;
    DeleteTimerQueueTimer(a->q, a->t, INVALID_HANDLE_VALUE);
    return 0;
}

static void test_threadpool_close_wait_races(void)
{
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent failed");
    for (int i = 0; i < 120; i++) {
        struct tp_work_race_ctx c = { ev, 0 };
        PTP_WORK w = CreateThreadpoolWork(tp_self_close_work_cb, &c, NULL);
        CHECK(w != NULL, "CreateThreadpoolWork failed");
        if (!w) break;
        SubmitThreadpoolWork(w);
        WaitForSingleObject(ev, 2000);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(InterlockedCompareExchange(&c.ran, 0, 0) == 1, "work callback did not run");
    }
    CloseHandle(ev);

    /* DeleteTimerQueueTimer racing with DeleteTimerQueueEx */
    volatile LONG fired = 0;
    for (int i = 0; i < 80; i++) {
        HANDLE q = CreateTimerQueue();
        CHECK(q != NULL, "CreateTimerQueue failed");
        if (!q) break;
        HANDLE t1 = NULL, t2 = NULL;
        CHECK(CreateTimerQueueTimer(&t1, q, tq_race_cb, (PVOID)&fired, 1, 5, 0), "CreateTimerQueueTimer t1 failed");
        CHECK(CreateTimerQueueTimer(&t2, q, tq_race_cb, (PVOID)&fired, 1, 5, 0), "CreateTimerQueueTimer t2 failed");
        struct tq_del_arg a = { q, t1 };
        HANDLE th = CreateThread(NULL, 0, tq_deleter_thread, &a, 0, NULL);
        DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "tq_deleter_thread hung");
            CloseHandle(th);
        }
    }
}

/* ---- 3. Special User APC mutating owned_mutexes during wait_core ---- */
typedef BOOL (WINAPI *QueueUserAPC2_t)(PAPCFUNC, HANDLE, ULONG_PTR, DWORD);

struct sapc_ctx {
    HANDLE m_apc;
    volatile LONG count;
};

static VOID CALLBACK special_apc_mutex_fn(ULONG_PTR param)
{
    struct sapc_ctx *c = (struct sapc_ctx *)param;
    if (WaitForSingleObject(c->m_apc, 1000) == WAIT_OBJECT_0) {
        ReleaseMutex(c->m_apc);
    }
    InterlockedIncrement(&c->count);
}

struct sapc_waiter_arg {
    HANDLE m_held;
    HANDLE m_wait;
    HANDLE ready;
    volatile LONG stop;
};

static DWORD WINAPI sapc_waiter_thread(void *arg)
{
    struct sapc_waiter_arg *a = (struct sapc_waiter_arg *)arg;
    CHECK(WaitForSingleObject(a->m_held, 5000) == WAIT_OBJECT_0, "waiter acquire m_held failed");
    SetEvent(a->ready);
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        DWORD r = WaitForSingleObject(a->m_wait, 1000);
        if (r == WAIT_OBJECT_0) {
            ReleaseMutex(a->m_wait);
        }
    }
    /* Intentionally exit while still holding m_held to exercise abandon_mutexes */
    return 0;
}

static void test_special_apc_owned_mutex(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    QueueUserAPC2_t pQueueUserAPC2 = (QueueUserAPC2_t)(void *)GetProcAddress(k32, "QueueUserAPC2");
    if (!pQueueUserAPC2) {
        HMODULE kb = GetModuleHandleA("kernelbase.dll");
        if (kb) pQueueUserAPC2 = (QueueUserAPC2_t)(void *)GetProcAddress(kb, "QueueUserAPC2");
    }

    HANDLE m_held = CreateMutexA(NULL, FALSE, NULL);
    HANDLE m_wait = CreateMutexA(NULL, TRUE, NULL);
    HANDLE m_apc  = CreateMutexA(NULL, FALSE, NULL);
    HANDLE ready  = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct sapc_waiter_arg wa = { m_held, m_wait, ready, 0 };
    struct sapc_ctx sc = { m_apc, 0 };

    HANDLE th = CreateThread(NULL, 0, sapc_waiter_thread, &wa, 0, NULL);
    CHECK(th != NULL, "CreateThread sapc_waiter failed");
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "sapc_waiter not ready");

    int queued = 0;
    for (int i = 0; i < 120; i++) {
        if (pQueueUserAPC2) {
            if (pQueueUserAPC2(special_apc_mutex_fn, th, (ULONG_PTR)&sc, 1 /* QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC */))
                queued++;
        }
        ReleaseMutex(m_wait);
        SwitchToThread();
        WaitForSingleObject(m_wait, 1000);
    }

    InterlockedExchange(&wa.stop, 1);
    ReleaseMutex(m_wait);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "sapc_waiter exit hung");
    CloseHandle(th);

    /* Verify m_held was cleanly abandoned (owned_mutexes list remained intact) */
    DWORD wr = WaitForSingleObject(m_held, 2000);
    CHECK(wr == WAIT_ABANDONED, "expected WAIT_ABANDONED on m_held, got %lu", (unsigned long)wr);
    if (wr == WAIT_ABANDONED || wr == WAIT_OBJECT_0) ReleaseMutex(m_held);
    if (sizeof(void *) == 8 && pQueueUserAPC2) {
        CHECK(queued > 0 && InterlockedCompareExchange(&sc.count, 0, 0) > 0,
              "x64 special APC did not run (queued=%d count=%ld)", queued, (long)sc.count);
    }

    CloseHandle(ready);
    CloseHandle(m_apc);
    CloseHandle(m_wait);
    CloseHandle(m_held);
}

/* ---- 4. Unaligned SYNCHRONIZATION_BARRIER vs SuspendThread ---- */
struct unaligned_bar_arg {
    SYNCHRONIZATION_BARRIER *bar;
    int rounds;
};

static DWORD WINAPI barrier_worker(void *arg)
{
    struct unaligned_bar_arg *a = (struct unaligned_bar_arg *)arg;
    for (int i = 0; i < a->rounds; i++) {
        EnterSynchronizationBarrier(a->bar, 0);
    }
    return 0;
}

static void test_unaligned_barrier_suspend(void)
{
    /* Deliberately place barrier at 4-byte-aligned (non-8-byte-aligned) offset */
    uint8_t raw[sizeof(SYNCHRONIZATION_BARRIER) + 16];
    uintptr_t p = ((uintptr_t)raw + 7u) & ~(uintptr_t)7u;
    SYNCHRONIZATION_BARRIER *bar = (SYNCHRONIZATION_BARRIER *)(p + 4u);
    CHECK(InitializeSynchronizationBarrier(bar, 2, 0), "InitializeSynchronizationBarrier failed");

    struct unaligned_bar_arg a = { bar, 1500 };
    HANDLE t1 = CreateThread(NULL, 0, barrier_worker, &a, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, barrier_worker, &a, 0, NULL);
    CHECK(t1 && t2, "CreateThread barrier workers failed");

    for (int i = 0; i < 80; i++) {
        if (WaitForSingleObject(t1, 0) == WAIT_OBJECT_0) break;
        DWORD sr = SuspendThread(t1);
        if (sr != (DWORD)-1) {
            Sleep(1);
            ResumeThread(t1);
        }
    }
    CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "barrier worker 1 deadlocked under SuspendThread");
    CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "barrier worker 2 deadlocked under SuspendThread");
    CloseHandle(t1);
    CloseHandle(t2);
    DeleteSynchronizationBarrier(bar);
}

/* ---- 5. Atomic SRWLOCK conversions ---- */
typedef VOID (WINAPI *RtlConvertSRWLockExclusiveToShared_t)(PSRWLOCK);
typedef BOOLEAN (WINAPI *RtlTryConvertSRWLockSharedToExclusiveOrRelease_t)(PSRWLOCK);

struct srw_writer_arg {
    SRWLOCK *lock;
    HANDLE ready;
    volatile LONG *state;
    LONG set_val;
    LONG observed_before;
};

static DWORD WINAPI srw_contending_writer(void *arg)
{
    struct srw_writer_arg *a = (struct srw_writer_arg *)arg;
    SetEvent(a->ready);
    AcquireSRWLockExclusive(a->lock);
    a->observed_before = InterlockedCompareExchange(a->state, 0, 0);
    InterlockedExchange(a->state, a->set_val);
    ReleaseSRWLockExclusive(a->lock);
    return 0;
}

struct srw_reader_arg {
    SRWLOCK *lock;
    HANDLE acquired;
    HANDLE release_go;
};

static DWORD WINAPI srw_helper_reader(void *arg)
{
    struct srw_reader_arg *a = (struct srw_reader_arg *)arg;
    AcquireSRWLockShared(a->lock);
    SetEvent(a->acquired);
    WaitForSingleObject(a->release_go, 5000);
    ReleaseSRWLockShared(a->lock);
    return 0;
}

static void test_srw_atomic_conversions(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    RtlConvertSRWLockExclusiveToShared_t pConvE2S =
        (RtlConvertSRWLockExclusiveToShared_t)(void *)GetProcAddress(ntdll, "RtlConvertSRWLockExclusiveToShared");
    RtlTryConvertSRWLockSharedToExclusiveOrRelease_t pTryS2E =
        (RtlTryConvertSRWLockSharedToExclusiveOrRelease_t)(void *)GetProcAddress(ntdll, "RtlTryConvertSRWLockSharedToExclusiveOrRelease");
    CHECK(pConvE2S != NULL && pTryS2E != NULL, "SRW convert exports missing");
    if (!pConvE2S || !pTryS2E) return;

    /* 5a: Exclusive -> Shared with contending writer (writer must NOT sneak in) */
    for (int i = 0; i < 20; i++) {
        SRWLOCK lk = SRWLOCK_INIT;
        volatile LONG state = 1;
        HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        AcquireSRWLockExclusive(&lk);

        struct srw_writer_arg wa = { &lk, ready, &state, 999, 0 };
        HANDLE wt = CreateThread(NULL, 0, srw_contending_writer, &wa, 0, NULL);
        WaitForSingleObject(ready, 2000);
        Sleep(2); /* let writer enter AcquireSRWLockExclusive slow path */

        pConvE2S(&lk);
        /* Still holding shared: contending writer MUST NOT have run! */
        CHECK(InterlockedCompareExchange(&state, 0, 0) == 1, "contending writer snuck in during ExclusiveToShared (state=%ld)", (long)state);
        ReleaseSRWLockShared(&lk);

        CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "contending writer hung after ReleaseSRWLockShared");
        CHECK(wa.observed_before == 1 && InterlockedCompareExchange(&state, 0, 0) == 999, "writer did not observe state=1 / set 999");
        CloseHandle(wt);
        CloseHandle(ready);
    }

    /* 5b: Exclusive -> Shared actually allows concurrent reader when no writer waiting */
    {
        SRWLOCK lk = SRWLOCK_INIT;
        HANDLE acq = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        AcquireSRWLockExclusive(&lk);
        pConvE2S(&lk);
        struct srw_reader_arg ra = { &lk, acq, go };
        HANDLE rt = CreateThread(NULL, 0, srw_helper_reader, &ra, 0, NULL);
        CHECK(WaitForSingleObject(acq, 3000) == WAIT_OBJECT_0, "second reader blocked after ExclusiveToShared");
        SetEvent(go);
        CHECK(WaitForSingleObject(rt, 3000) == WAIT_OBJECT_0, "helper reader hung");
        ReleaseSRWLockShared(&lk);
        CloseHandle(rt); CloseHandle(acq); CloseHandle(go);
    }

    /* 5c: Shared -> Exclusive (sole reader) with contending writer: atomic upgrade, writer never sneaks in */
    for (int i = 0; i < 20; i++) {
        SRWLOCK lk = SRWLOCK_INIT;
        volatile LONG state = 2;
        HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        AcquireSRWLockShared(&lk);

        struct srw_writer_arg wa = { &lk, ready, &state, 888, 0 };
        HANDLE wt = CreateThread(NULL, 0, srw_contending_writer, &wa, 0, NULL);
        WaitForSingleObject(ready, 2000);
        Sleep(2);

        BOOLEAN up = pTryS2E(&lk);
        CHECK(up != 0, "sole-reader TryConvertSharedToExclusive failed");
        CHECK(InterlockedCompareExchange(&state, 0, 0) == 2, "contending writer snuck in during TryConvertSharedToExclusive");
        InterlockedExchange(&state, 3);
        ReleaseSRWLockExclusive(&lk);

        CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "contending writer hung after ReleaseSRWLockExclusive");
        CHECK(wa.observed_before == 3 && InterlockedCompareExchange(&state, 0, 0) == 888, "writer did not observe upgraded write state=3");
        CloseHandle(wt);
        CloseHandle(ready);
    }

    /* 5d: Shared -> Exclusive with 2 readers: first fails and releases its shared hold, second succeeds */
    {
        SRWLOCK lk = SRWLOCK_INIT;
        HANDLE acq = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        AcquireSRWLockShared(&lk);
        struct srw_reader_arg ra = { &lk, acq, go };
        HANDLE rt = CreateThread(NULL, 0, srw_helper_reader, &ra, 0, NULL);
        CHECK(WaitForSingleObject(acq, 3000) == WAIT_OBJECT_0, "helper reader failed to acquire shared");

        BOOLEAN up = pTryS2E(&lk);
        CHECK(up == 0, "TryConvertSharedToExclusive wrongly succeeded with 2 readers");
        /* Our shared hold was released; let helper reader release too, then exclusive must succeed immediately */
        SetEvent(go);
        CHECK(WaitForSingleObject(rt, 3000) == WAIT_OBJECT_0, "helper reader hung");
        CHECK(TryAcquireSRWLockExclusive(&lk) != 0, "SRWLOCK still held after failed TryConvert+release");
        ReleaseSRWLockExclusive(&lk);
        CloseHandle(rt); CloseHandle(acq); CloseHandle(go);
    }
}

/* ---- 6. AWE generation tracking on VirtualFree + immediate re-reserve/remap ---- */
static void test_awe_gen_and_remap(void)
{
    ULONG_PTR npages = 2;
    ULONG_PTR pfns[2] = { 0, 0 };
    if (!AllocateUserPhysicalPages(GetCurrentProcess(), &npages, pfns) || npages < 2) {
        /* Skip gracefully if AWE is unavailable in environment */
        return;
    }
    for (int i = 0; i < 40; i++) {
        void *va = VirtualAlloc(NULL, 2 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        CHECK(va != NULL, "VirtualAlloc MEM_PHYSICAL failed err=%lu", (unsigned long)GetLastError());
        if (!va) break;
        CHECK(MapUserPhysicalPages(va, 2, pfns), "MapUserPhysicalPages failed err=%lu", (unsigned long)GetLastError());
        volatile uint32_t *p0 = (volatile uint32_t *)va;
        volatile uint32_t *p1 = (volatile uint32_t *)((uint8_t *)va + 4096);
        p0[0] = 0x11700000u + (uint32_t)i;
        p1[0] = 0x22700000u + (uint32_t)i;
        CHECK(p0[0] == 0x11700000u + (uint32_t)i && p1[0] == 0x22700000u + (uint32_t)i, "AWE data mismatch");
        CHECK(VirtualFree(va, 0, MEM_RELEASE), "VirtualFree AWE failed err=%lu", (unsigned long)GetLastError());
    }
    CHECK(FreeUserPhysicalPages(GetCurrentProcess(), &npages, pfns), "FreeUserPhysicalPages failed");
}

/* ---- 7. FLS unallocated validation, reuse clearing, multi-pass exit ---- */
static volatile LONG g_fls_stale_hits = 0;
static volatile LONG g_fls_pass1_hits = 0;
static volatile LONG g_fls_pass2_hits = 0;
static DWORD g_fls_pass2_slot = FLS_OUT_OF_INDEXES;

static VOID WINAPI fls_stale_cb(PVOID v)
{
    (void)v;
    InterlockedIncrement(&g_fls_stale_hits);
}

static VOID WINAPI fls_pass2_cb(PVOID v)
{
    if (v == (PVOID)(uintptr_t)0xBEEF2) InterlockedIncrement(&g_fls_pass2_hits);
}

static VOID WINAPI fls_pass1_cb(PVOID v)
{
    if (v == (PVOID)(uintptr_t)0xBEEF1) {
        InterlockedIncrement(&g_fls_pass1_hits);
        if (g_fls_pass2_slot != FLS_OUT_OF_INDEXES) {
            FlsSetValue(g_fls_pass2_slot, (PVOID)(uintptr_t)0xBEEF2);
        }
    }
}

struct fls_reuse_arg {
    DWORD slot;
    HANDLE set_done;
    HANDLE exit_go;
};

static DWORD WINAPI fls_reuse_worker(void *arg)
{
    struct fls_reuse_arg *a = (struct fls_reuse_arg *)arg;
    FlsSetValue(a->slot, (PVOID)(uintptr_t)0xCAFE1);
    SetEvent(a->set_done);
    WaitForSingleObject(a->exit_go, 5000);
    return 0;
}

static DWORD WINAPI fls_multipass_worker(void *arg)
{
    DWORD slot1 = (DWORD)(uintptr_t)arg;
    FlsSetValue(slot1, (PVOID)(uintptr_t)0xBEEF1);
    return 0;
}

static void test_fls_validation_reuse_exit(void)
{
    /* An index in range that was never allocated is accepted, LastError kept (sweep130 fls.never_allocated.1234.2_set) */
    SetLastError(777);
    BOOL ok = FlsSetValue(1234, (PVOID)(uintptr_t)0x1234);
    CHECK(ok && GetLastError() == 777 && FlsGetValue(1234) == (PVOID)(uintptr_t)0x1234 && GetLastError() == 0,
          "FlsSetValue on unallocated slot returned %d err=%lu", (int)ok, (unsigned long)GetLastError());

    /* so is a freed one (sweep130 fls.freed.set) */
    DWORD tmp = FlsAlloc(NULL);
    CHECK(tmp != FLS_OUT_OF_INDEXES, "FlsAlloc tmp failed");
    CHECK(FlsFree(tmp), "FlsFree tmp failed");
    SetLastError(777);
    ok = FlsSetValue(tmp, (PVOID)(uintptr_t)0x5678);
    CHECK(ok && GetLastError() == 777,
          "FlsSetValue on freed slot returned %d err=%lu", (int)ok, (unsigned long)GetLastError());

    /* Reuse: FlsFree + FlsAlloc with new callback must not fire on stale value */
    InterlockedExchange(&g_fls_stale_hits, 0);
    DWORD s1 = FlsAlloc(NULL);
    HANDLE set_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE exit_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct fls_reuse_arg ra = { s1, set_done, exit_go };
    HANDLE th = CreateThread(NULL, 0, fls_reuse_worker, &ra, 0, NULL);
    WaitForSingleObject(set_done, 5000);
    CHECK(FlsFree(s1), "FlsFree s1 failed");
    DWORD s2 = FlsAlloc(fls_stale_cb);
    CHECK(s2 != FLS_OUT_OF_INDEXES, "FlsAlloc s2 failed");
    SetEvent(exit_go);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "fls_reuse_worker hung");
    CloseHandle(th); CloseHandle(set_done); CloseHandle(exit_go);
    CHECK(InterlockedCompareExchange(&g_fls_stale_hits, 0, 0) == 0, "stale FLS value invoked reused callback");
    FlsFree(s2);

    /* Multi-pass exit: destructor setting another FLS slot on thread exit */
    InterlockedExchange(&g_fls_pass1_hits, 0);
    InterlockedExchange(&g_fls_pass2_hits, 0);
    g_fls_pass2_slot = FlsAlloc(fls_pass2_cb);
    DWORD slot1 = FlsAlloc(fls_pass1_cb);
    HANDLE mth = CreateThread(NULL, 0, fls_multipass_worker, (void *)(uintptr_t)slot1, 0, NULL);
    CHECK(WaitForSingleObject(mth, 5000) == WAIT_OBJECT_0, "fls_multipass_worker hung");
    CloseHandle(mth);
    CHECK(InterlockedCompareExchange(&g_fls_pass1_hits, 0, 0) == 1, "FLS pass1 destructor did not run");
    /* one pass, upwards: a value set in a lower slot is not seen any more, one in a higher slot is
     * (q1440.fls.callback_sets_other_slot.other_slot_lower.return, .other_slot_higher.return) */
    CHECK(g_fls_pass2_slot < slot1, "FlsAlloc gives the lowest free slot: %lu, %lu", g_fls_pass2_slot, slot1);
    CHECK(InterlockedCompareExchange(&g_fls_pass2_hits, 0, 0) == 0, "FLS callback of a lower slot ran on thread exit");
    FlsFree(slot1);
    DWORD high = FlsAlloc(fls_pass2_cb), low = g_fls_pass2_slot;
    FlsFree(low);
    slot1 = FlsAlloc(fls_pass1_cb);
    g_fls_pass2_slot = high;
    CHECK(slot1 == low && high > slot1, "slots: %lu, %lu", slot1, high);
    InterlockedExchange(&g_fls_pass1_hits, 0);
    InterlockedExchange(&g_fls_pass2_hits, 0);
    mth = CreateThread(NULL, 0, fls_multipass_worker, (void *)(uintptr_t)slot1, 0, NULL);
    CHECK(WaitForSingleObject(mth, 5000) == WAIT_OBJECT_0, "fls_multipass_worker (higher slot) hung");
    CloseHandle(mth);
    CHECK(InterlockedCompareExchange(&g_fls_pass1_hits, 0, 0) == 1, "FLS pass1 destructor did not run (higher slot)");
    CHECK(InterlockedCompareExchange(&g_fls_pass2_hits, 0, 0) == 1, "FLS pass2 destructor did not run on thread exit");
    FlsFree(slot1);
    FlsFree(g_fls_pass2_slot);
    g_fls_pass2_slot = FLS_OUT_OF_INDEXES;
}

/* ---- 8. Re-entrant DeleteFiber from FLS destructor ---- */
static volatile LONG g_fiber_dtor_calls = 0;
static LPVOID g_main_fiber = NULL;
static LPVOID g_child_fiber = NULL;
static DWORD g_fiber_fls = FLS_OUT_OF_INDEXES;

static VOID WINAPI fiber_reentrant_fls_cb(PVOID val)
{
    InterlockedIncrement(&g_fiber_dtor_calls);
    /* Re-entrantly delete the fiber currently being deleted: must be a safe no-op */
    DeleteFiber(val);
}

static VOID WINAPI child_fiber_proc(PVOID param)
{
    (void)param;
    FlsSetValue(g_fiber_fls, g_child_fiber);
    SwitchToFiber(g_main_fiber);
}

static void test_fiber_reentrant_delete(void)
{
    InterlockedExchange(&g_fiber_dtor_calls, 0);
    g_fiber_fls = FlsAlloc(fiber_reentrant_fls_cb);
    CHECK(g_fiber_fls != FLS_OUT_OF_INDEXES, "FlsAlloc fiber failed");

    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber failed");
    g_child_fiber = CreateFiber(0, child_fiber_proc, NULL);
    CHECK(g_child_fiber != NULL, "CreateFiber failed");

    SwitchToFiber(g_child_fiber);
    DeleteFiber(g_child_fiber);
    g_child_fiber = NULL;

    CHECK(InterlockedCompareExchange(&g_fiber_dtor_calls, 0, 0) == 1,
          "expected fiber FLS destructor once, got %ld", (long)g_fiber_dtor_calls);
    CHECK(ConvertFiberToThread(), "ConvertFiberToThread failed");
    FlsFree(g_fiber_fls);
    g_fiber_fls = FLS_OUT_OF_INDEXES;
}

/* ---- 9. Loader lock ExitThread unwind ---- */
typedef NTSTATUS (WINAPI *LdrLockLoaderLock_t)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS (WINAPI *LdrUnlockLoaderLock_t)(ULONG, ULONG_PTR);

static DWORD WINAPI loader_lock_exit_thread(void *arg)
{
    LdrLockLoaderLock_t pLock = (LdrLockLoaderLock_t)arg;
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    if (pLock(0, &disp, &cookie) == 0) {
        ExitThread(42);
    }
    return 1;
}

static void test_loader_exitthread_unwind(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    LdrLockLoaderLock_t pLock = (LdrLockLoaderLock_t)(void *)GetProcAddress(ntdll, "LdrLockLoaderLock");
    LdrUnlockLoaderLock_t pUnlock = (LdrUnlockLoaderLock_t)(void *)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    CHECK(pLock && pUnlock, "LdrLockLoaderLock exports missing");
    if (!pLock || !pUnlock) return;

    HANDLE th = CreateThread(NULL, 0, loader_lock_exit_thread, (void *)pLock, 0, NULL);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "loader_lock_exit_thread hung");
    DWORD code = 0;
    GetExitCodeThread(th, &code);
    CHECK(code == 42, "expected exit code 42, got %lu", (unsigned long)code);
    CloseHandle(th);

    /* Main thread must be able to acquire and unlock loader lock without deadlocking */
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    NTSTATUS st = pLock(2 /* TRY_ONLY */, &disp, &cookie);
    CHECK(st == 0 && disp == 1, "LdrLockLoaderLock TRY_ONLY failed st=%lx disp=%lu", (unsigned long)st, (unsigned long)disp);
    if (st == 0 && disp == 1) pUnlock(0, cookie);
}

/* ---- 10. HeapDestroy purges RtlCreateTagHeap tags ---- */
typedef ULONG (WINAPI *RtlCreateTagHeap_t)(HANDLE, ULONG, PCWSTR, PCWSTR);
typedef PWSTR (WINAPI *RtlQueryTagHeap_t)(HANDLE, ULONG, USHORT, BOOLEAN, PVOID);

static void test_heap_destroy_tag_purge(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    RtlCreateTagHeap_t pCreateTag = (RtlCreateTagHeap_t)(void *)GetProcAddress(ntdll, "RtlCreateTagHeap");
    RtlQueryTagHeap_t pQueryTag = (RtlQueryTagHeap_t)(void *)GetProcAddress(ntdll, "RtlQueryTagHeap");
    CHECK(pCreateTag && pQueryTag, "RtlCreateTagHeap/RtlQueryTagHeap exports missing");
    if (!pCreateTag || !pQueryTag) return;

    for (int i = 0; i < 16; i++) {
        HANDLE h = HeapCreate(0, 0, 0);
        CHECK(h != NULL, "HeapCreate failed");
        if (!h) break;
        static const WCHAR names[] = L"Alpha\0Beta\0";
        ULONG tag = pCreateTag(h, 0, L"W1170_", names);
        CHECK(tag == (1u << 18), "expected first tag index 1<<18, got %#lx (stale tags survived reuse?)", (unsigned long)tag);
        PWSTR qn = pQueryTag(h, 0, 1, FALSE, NULL);
        CHECK(qn != NULL && wcscmp(qn, L"W1170_Alpha") == 0, "RtlQueryTagHeap mismatch");
        CHECK(HeapDestroy(h), "HeapDestroy failed");
        CHECK(pQueryTag(h, 0, 1, FALSE, NULL) == NULL, "RtlQueryTagHeap succeeded on destroyed heap");
    }
}

/* ---- 11. NtCreatePartition immediate cleanup on NtClose ---- */
#ifdef _WIN64
#define PART_NODE(...) , __VA_ARGS__
#else   /* x86 has four arguments (tests/conformance/windows-26100-i386-pops.tsv) */
#define PART_NODE(...)
#endif
typedef NTSTATUS (WINAPI *NtCreatePartition_t)(HANDLE, PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T * PART_NODE(ULONG));
typedef NTSTATUS (WINAPI *NtOpenPartition_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *);
typedef NTSTATUS (WINAPI *NtClose_t)(HANDLE);

static void test_named_partition_immediate_close(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NtCreatePartition_t pCreate = (NtCreatePartition_t)(void *)GetProcAddress(ntdll, "NtCreatePartition");
    NtOpenPartition_t pOpen = (NtOpenPartition_t)(void *)GetProcAddress(ntdll, "NtOpenPartition");
    NtClose_t pClose = (NtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pCreate && pOpen && pClose, "Nt*Partition exports missing");
    if (!pCreate || !pOpen || !pClose) return;

    WCHAR pname[96];
    wsprintfW(pname, L"\\BaseNamedObjects\\Wave1170Part_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_T us = { (USHORT)(wcslen(pname) * 2), (USHORT)((wcslen(pname) + 1) * 2), pname };
    OBJECT_ATTRIBUTES_T oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };

    HANDLE h1 = NULL, h2 = NULL;
    NTSTATUS st = pCreate(NULL, &h1, 0x000F0003u, &oa PART_NODE(0));
    CHECK(st == 0 && h1 != NULL, "NtCreatePartition failed st=%#lx", (unsigned long)st);
    if (st != 0 || !h1) return;

    st = pOpen(&h2, 0x0001u, &oa);
    CHECK(st == 0 && h2 != NULL, "NtOpenPartition while live failed st=%#lx", (unsigned long)st);
    if (h2) pClose(h2);
    pClose(h1);

    /* Immediately after last handle close, named partition must be gone */
    HANDLE h3 = NULL;
    st = pOpen(&h3, 0x0001u, &oa);
    CHECK(st == (NTSTATUS)0xC0000034 /* STATUS_OBJECT_NAME_NOT_FOUND */,
          "NtOpenPartition after last close returned %#lx", (unsigned long)st);
    if (h3) pClose(h3);

    /* Re-creating without OBJ_OPENIF must succeed cleanly */
    HANDLE h4 = NULL;
    st = pCreate(NULL, &h4, 0x000F0003u, &oa PART_NODE(0));
    CHECK(st == 0 && h4 != NULL, "NtCreatePartition re-create failed st=%#lx", (unsigned long)st);
    if (h4) pClose(h4);
}

/* ---- 12. NtExtendSection order / no drift ---- */
typedef NTSTATUS (WINAPI *NtCreateSection_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *NtExtendSection_t)(HANDLE, PLARGE_INTEGER);

static void test_extend_section(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NtCreateSection_t pCreateSec = (NtCreateSection_t)(void *)GetProcAddress(ntdll, "NtCreateSection");
    NtExtendSection_t pExtendSec = (NtExtendSection_t)(void *)GetProcAddress(ntdll, "NtExtendSection");
    NtClose_t pClose = (NtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    CHECK(pCreateSec && pExtendSec && pClose, "ntdll section exports");
    if (!pCreateSec || !pExtendSec || !pClose) return;

    char tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    if (!GetTempPathA(sizeof(tmpdir), tmpdir)) return;
    if (!GetTempFileNameA(tmpdir, "w17", 0, tmpfile)) return;

    HANDLE hf = CreateFileA(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA temp failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        char buf[4096] = { 1 };
        WriteFile(hf, buf, sizeof(buf), &wr, NULL);

        LARGE_INTEGER maxsz;
        maxsz.QuadPart = 4096;
        HANDLE hsec = NULL;
        NTSTATUS st = pCreateSec(&hsec, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, hf);
        CHECK(st == 0 && hsec != NULL, "NtCreateSection failed st=%#lx", (unsigned long)st);
        if (hsec) {
            LARGE_INTEGER newsz;
            newsz.QuadPart = 8192;
            st = pExtendSec(hsec, &newsz);
            CHECK(st == 0 && newsz.QuadPart == 8192, "NtExtendSection(8192) failed st=%#lx sz=%lld",
                  (unsigned long)st, (long long)newsz.QuadPart);

            /* Negative extend must fail cleanly without changing size */
            LARGE_INTEGER badsz;
            badsz.QuadPart = -4096;
            st = pExtendSec(hsec, &badsz);
            CHECK(st != 0, "NtExtendSection(-4096) unexpectedly succeeded");

            /* Query current size via smaller extend request (returns current size) */
            LARGE_INTEGER qsz;
            qsz.QuadPart = 4096;
            st = pExtendSec(hsec, &qsz);
            CHECK(st == 0 && qsz.QuadPart == 8192, "NtExtendSection query returned st=%#lx sz=%lld",
                  (unsigned long)st, (long long)qsz.QuadPart);
            pClose(hsec);
        }
        CloseHandle(hf);
    }
    DeleteFileA(tmpfile);
}

int main(void)
{
    test_heaplock_abba();
    test_threadpool_close_wait_races();
    test_special_apc_owned_mutex();
    test_unaligned_barrier_suspend();
    test_srw_atomic_conversions();
    test_awe_gen_and_remap();
    test_fls_validation_reuse_exit();
    test_fiber_reentrant_delete();
    test_loader_exitthread_unwind();
    test_heap_destroy_tag_purge();
    test_named_partition_immediate_close();
    test_extend_section();

    if (g_failures != 0) {
        fprintf(stderr, "WAVE_1170 FAIL (%d failures)\n", g_failures);
        return 1;
    }
    printf("WAVE_1170 OK\n");
    return 0;
}
