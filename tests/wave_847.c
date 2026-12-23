/*
 * Wave 847: Domain A Core Kernel/VM/SEH/Sync/Loader Race-Condition Regression Tests
 *   1. PAGE_WRITECOPY / PAGE_EXECUTE_WRITECOPY concurrent COW privatization (no zero-page / lost write)
 *   2. SetThreadDescription racing against rapid thread creation & exit (no pthread_t UAF)
 *   3. Concurrent FlsAlloc / FlsSetValue / FlsFree + thread exit & RtlProcessFlsData callbacks
 *   4. LdrEnumerateLoadedModules with re-entrant FreeLibrary inside callback (no LDR entry UAF)
 *   5. Threadpool cancel_queued + CloseThreadpoolWork / DeleteTimerQueueTimer done_event (no lost reap / hang)
 *   6. Fault handler (PAGE_GUARD + VEH) racing with SuspendThread / GetThreadContext / ResumeThread
 * Prints WAVE_847 OK.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ================================================================ 1. PAGE_WRITECOPY COW */
typedef struct {
    volatile uint32_t *base;
    size_t nwords;
    volatile LONG *stop;
    volatile LONG *zero_seen;
    volatile LONG *bad_seen;
} cow_reader_arg;

static DWORD WINAPI cow_reader_thread(LPVOID p)
{
    cow_reader_arg *a = (cow_reader_arg *)p;
    while (!InterlockedCompareExchange(a->stop, 0, 0)) {
        for (size_t i = 0; i < a->nwords; i++) {
            uint32_t v = a->base[i];
            uint32_t orig = 0xA55A0000u | (uint32_t)(i & 0xFFFFu);
            uint32_t wr   = 0x5AA50000u | (uint32_t)(i & 0xFFFFu);
            if (v == 0) {
                InterlockedIncrement(a->zero_seen);
                return 0;
            }
            if (v != orig && v != wr) {
                InterlockedIncrement(a->bad_seen);
                return 0;
            }
        }
    }
    return 0;
}

typedef struct {
    volatile uint32_t *base;
    size_t start_page;
    size_t step_pages;
    size_t npages;
} cow_writer_arg;

static DWORD WINAPI cow_writer_thread(LPVOID p)
{
    cow_writer_arg *a = (cow_writer_arg *)p;
    for (size_t pg = a->start_page; pg < a->npages; pg += a->step_pages) {
        size_t base_i = pg * 1024;
        for (size_t k = 0; k < 1024; k += 64) {
            size_t idx = base_i + k;
            a->base[idx] = 0x5AA50000u | (uint32_t)(idx & 0xFFFFu);
        }
    }
    return 0;
}

typedef int (WINAPI *exec_fn_t)(void);
typedef struct {
    exec_fn_t fn;
    volatile LONG *stop;
    volatile LONG *bad;
} cow_exec_arg;

static DWORD WINAPI cow_exec_thread(LPVOID p)
{
    cow_exec_arg *a = (cow_exec_arg *)p;
    while (!InterlockedCompareExchange(a->stop, 0, 0)) {
        if (a->fn() != 42) {
            InterlockedIncrement(a->bad);
            return 0;
        }
    }
    return 0;
}

static void test_cow_writecopy_concurrent(void)
{
    const size_t npages = 16;
    const size_t nbytes = npages * 4096;
    const size_t nwords = nbytes / sizeof(uint32_t);

    HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, (DWORD)nbytes, NULL);
    CHECK(fm != NULL);
    if (!fm) return;

    uint32_t *ref_view = (uint32_t *)MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, nbytes);
    CHECK(ref_view != NULL);
    if (!ref_view) { CloseHandle(fm); return; }

    for (int round = 0; round < 12; round++) {
        for (size_t i = 0; i < nwords; i++)
            ref_view[i] = 0xA55A0000u | (uint32_t)(i & 0xFFFFu);

        uint32_t *view = (uint32_t *)MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, nbytes);
        CHECK(view != NULL);
        if (!view) break;

        DWORD old = 0;
        CHECK(VirtualProtect(view, nbytes, PAGE_WRITECOPY, &old));

        volatile LONG stop = 0, zero_seen = 0, bad_seen = 0;
        cow_reader_arg rarg = { view, nwords, &stop, &zero_seen, &bad_seen };
        HANDLE readers[4];
        for (int i = 0; i < 4; i++)
            readers[i] = CreateThread(NULL, 0, cow_reader_thread, &rarg, 0, NULL);

        cow_writer_arg warg0 = { view, 0, 2, npages };
        cow_writer_arg warg1 = { view, 1, 2, npages };
        HANDLE w0 = CreateThread(NULL, 0, cow_writer_thread, &warg0, 0, NULL);
        HANDLE w1 = CreateThread(NULL, 0, cow_writer_thread, &warg1, 0, NULL);

        WaitForSingleObject(w0, 10000);
        WaitForSingleObject(w1, 10000);
        InterlockedExchange(&stop, 1);
        WaitForMultipleObjects(4, readers, TRUE, 10000);
        CloseHandle(w0);
        CloseHandle(w1);
        for (int i = 0; i < 4; i++) CloseHandle(readers[i]);

        CHECK(zero_seen == 0);
        CHECK(bad_seen == 0);

        /* Verify every written word persisted and ref_view stayed untouched */
        for (size_t pg = 0; pg < npages; pg++) {
            size_t base_i = pg * 1024;
            for (size_t k = 0; k < 1024; k += 64) {
                size_t idx = base_i + k;
                uint32_t exp_wr = 0x5AA50000u | (uint32_t)(idx & 0xFFFFu);
                uint32_t exp_orig = 0xA55A0000u | (uint32_t)(idx & 0xFFFFu);
                if (view[idx] != exp_wr) { CHECK(view[idx] == exp_wr); break; }
                if (ref_view[idx] != exp_orig) { CHECK(ref_view[idx] == exp_orig); break; }
            }
        }
        UnmapViewOfFile(view);
    }

    /* PAGE_EXECUTE_WRITECOPY concurrent exec + write privatization */
    for (int round = 0; round < 8; round++) {
        uint8_t *code = (uint8_t *)MapViewOfFile(fm, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0, 4096);
        CHECK(code != NULL);
        if (!code) break;
        /* mov eax, 42; ret (valid on both x86_64 and i386 with 0 args) */
        static const uint8_t stub[6] = { 0xB8, 42, 0, 0, 0, 0xC3 };
        memcpy(code, stub, sizeof stub);
        code[0x100] = 0x11;
        FlushInstructionCache(GetCurrentProcess(), code, 4096);

        DWORD old = 0;
        CHECK(VirtualProtect(code, 4096, PAGE_EXECUTE_WRITECOPY, &old));

        volatile LONG stop = 0, bad = 0;
        cow_exec_arg earg = { (exec_fn_t)(void *)code, &stop, &bad };
        HANDLE th = CreateThread(NULL, 0, cow_exec_thread, &earg, 0, NULL);
        Sleep(1);
        code[0x100] = 0x22;   /* trigger COW fault on executable page while th executes code[0..5] */
        Sleep(2);
        InterlockedExchange(&stop, 1);
        WaitForSingleObject(th, 10000);
        CloseHandle(th);

        CHECK(bad == 0);
        CHECK(code[0x100] == 0x22);
        CHECK(((uint8_t *)ref_view)[0x100] == 0x11);
        UnmapViewOfFile(code);
    }

    UnmapViewOfFile(ref_view);
    CloseHandle(fm);
}

/* ================================================================ 2. SetThreadDescription race */
typedef HRESULT (WINAPI *SetThreadDescription_t)(HANDLE, PCWSTR);
typedef HRESULT (WINAPI *GetThreadDescription_t)(HANDLE, PWSTR *);

static DWORD WINAPI short_lived_thread(LPVOID p)
{
    int spins = (int)(intptr_t)p;
    for (volatile int i = 0; i < spins; i++) {}
    return 0;
}

static void test_set_thread_description_race(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    SetThreadDescription_t pSet = (SetThreadDescription_t)(void *)GetProcAddress(k32, "SetThreadDescription");
    GetThreadDescription_t pGet = (GetThreadDescription_t)(void *)GetProcAddress(k32, "GetThreadDescription");
    CHECK(pSet != NULL && pGet != NULL);
    if (!pSet || !pGet) return;

    /* Self set/get/clear */
    CHECK(SUCCEEDED(pSet(GetCurrentThread(), L"wave847-main")));
    PWSTR desc = NULL;
    CHECK(SUCCEEDED(pGet(GetCurrentThread(), &desc)) && desc && wcscmp(desc, L"wave847-main") == 0);
    if (desc) LocalFree(desc);
    CHECK(SUCCEEDED(pSet(GetCurrentThread(), L"")));
    desc = NULL;
    CHECK(SUCCEEDED(pGet(GetCurrentThread(), &desc)) && desc && desc[0] == 0);
    if (desc) LocalFree(desc);

    /* Race SetThreadDescription against rapid thread exit & reaping */
    for (int i = 0; i < 80; i++) {
        HANDLE th = CreateThread(NULL, 0, short_lived_thread, (LPVOID)(intptr_t)((i % 5) * 200), 0, NULL);
        CHECK(th != NULL);
        if (!th) continue;
        HRESULT hr1 = pSet(th, L"short-worker-very-long-name-12345");
        HRESULT hr2 = pSet(th, L"w2");
        CHECK(SUCCEEDED(hr1));
        CHECK(SUCCEEDED(hr2));
        WaitForSingleObject(th, 10000);
        /* Also call after exit */
        CHECK(SUCCEEDED(pSet(th, L"after-exit")));
        desc = NULL;
        CHECK(SUCCEEDED(pGet(th, &desc)) && desc && wcscmp(desc, L"after-exit") == 0);
        if (desc) LocalFree(desc);
        CloseHandle(th);
    }
}

/* ================================================================ 3. FLS concurrent callbacks */
static volatile LONG g_fls_cb_a = 0;
static volatile LONG g_fls_cb_b = 0;
static volatile LONG g_fls_wrong_tag = 0;

static VOID WINAPI fls_cb_a(PVOID v)
{
    uintptr_t u = (uintptr_t)v;
    if ((u & 0xFFFF0000u) != 0xAAA00000u) InterlockedIncrement(&g_fls_wrong_tag);
    InterlockedIncrement(&g_fls_cb_a);
}

static VOID WINAPI fls_cb_b(PVOID v)
{
    uintptr_t u = (uintptr_t)v;
    if ((u & 0xFFFF0000u) != 0xBBB00000u) InterlockedIncrement(&g_fls_wrong_tag);
    InterlockedIncrement(&g_fls_cb_b);
}

typedef struct {
    DWORD slots[8];
    volatile LONG *ready;
    volatile LONG *go;
} fls_worker_arg;

static DWORD WINAPI fls_worker_thread(LPVOID p)
{
    fls_worker_arg *a = (fls_worker_arg *)p;
    for (int i = 0; i < 8; i++) {
        FlsSetValue(a->slots[i], (PVOID)(uintptr_t)(0xAAA00000u | (unsigned)(i + 1)));
    }
    InterlockedIncrement(a->ready);
    while (!InterlockedCompareExchange(a->go, 0, 0)) SwitchToThread();
    return 0;
}

typedef VOID (WINAPI *RtlProcessFlsData_t)(PVOID, ULONG);

static void test_fls_concurrent(void)
{
    g_fls_cb_a = 0;
    g_fls_cb_b = 0;
    g_fls_wrong_tag = 0;

    LONG expected_a = 0;
    for (int round = 0; round < 20; round++) {
        fls_worker_arg arg;
        volatile LONG ready = 0, go = 0;
        arg.ready = &ready;
        arg.go = &go;
        for (int i = 0; i < 8; i++) {
            arg.slots[i] = FlsAlloc(fls_cb_a);
            CHECK(arg.slots[i] != FLS_OUT_OF_INDEXES);
        }

        HANDLE ths[4];
        for (int t = 0; t < 4; t++)
            ths[t] = CreateThread(NULL, 0, fls_worker_thread, &arg, 0, NULL);

        while (InterlockedCompareExchange(&ready, 0, 0) < 4) Sleep(0);
        expected_a += 4 * 8;

        /* Release threads to exit while concurrently freeing & reusing slots with fls_cb_b */
        InterlockedExchange(&go, 1);
        DWORD reused[4];
        for (int i = 0; i < 4; i++) {
            CHECK(FlsFree(arg.slots[i]));
            reused[i] = FlsAlloc(fls_cb_b);
            CHECK(reused[i] != FLS_OUT_OF_INDEXES);
        }

        WaitForMultipleObjects(4, ths, TRUE, 10000);
        for (int t = 0; t < 4; t++) CloseHandle(ths[t]);

        for (int i = 4; i < 8; i++) CHECK(FlsFree(arg.slots[i]));
        for (int i = 0; i < 4; i++) CHECK(FlsFree(reused[i]));
    }

    CHECK(g_fls_wrong_tag == 0);
    CHECK(g_fls_cb_b == 0);
    CHECK(g_fls_cb_a == expected_a);

    /* RtlProcessFlsData(NULL, 1) no-op + explicit TEB::FlsSlots callback-once safety check (Win11 26100) */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    RtlProcessFlsData_t pProcFls = (RtlProcessFlsData_t)(void *)GetProcAddress(ntdll, "RtlProcessFlsData");
    if (pProcFls) {
        LONG before = g_fls_cb_a;
        DWORD s = FlsAlloc(fls_cb_a);
        CHECK(s != FLS_OUT_OF_INDEXES);
        CHECK(FlsSetValue(s, (PVOID)(uintptr_t)0xAAA00099u));
        pProcFls(NULL, 1);
        CHECK(g_fls_cb_a == before);
        void **slot_ptr = (void **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x17C8 : 0xFB4));
        void *fls_data = *slot_ptr;
        CHECK(fls_data != NULL);
        if (fls_data) {
            *slot_ptr = NULL;
            pProcFls(fls_data, 1);
            CHECK(g_fls_cb_a == before + 1);
            CHECK(FlsFree(s));
            /* Must not fire a second time after RtlProcessFlsData already cleared it */
            CHECK(g_fls_cb_a == before + 1);
            pProcFls(fls_data, 2);
        } else {
            CHECK(FlsFree(s));
        }
    }
}

/* ================================================================ 4. LdrEnumerateLoadedModules re-entrant FreeLibrary */
typedef VOID (WINAPI *LDR_ENUM_CB)(PVOID entry, PVOID ctx, BOOLEAN *stop);
typedef NTSTATUS (WINAPI *LdrEnumerateLoadedModules_t)(ULONG flags, LDR_ENUM_CB cb, PVOID ctx);

typedef struct {
    HMODULE target;
    int saw_target;
    int freed_ok;
    int count;
} ldr_enum_ctx;

static VOID WINAPI ldr_enum_cb(PVOID entry, PVOID ctx_p, BOOLEAN *stop)
{
    ldr_enum_ctx *c = (ldr_enum_ctx *)ctx_p;
    c->count++;
    /* LDR_DATA_TABLE_ENTRY.DllBase is at offset 0x30 on x64 and 0x18 on x86 */
#ifdef _WIN64
    void *dll_base = *(void **)((uint8_t *)entry + 0x30);
#else
    void *dll_base = *(void **)((uint8_t *)entry + 0x18);
#endif
    if (dll_base == (void *)c->target) {
        c->saw_target++;
        if (FreeLibrary(c->target)) c->freed_ok++;
        /* Entry must remain readable after re-entrant FreeLibrary because LdrEnumerateLoadedModules pinned it */
#ifdef _WIN64
        void *still_base = *(void *volatile *)((uint8_t *)entry + 0x30);
#else
        void *still_base = *(void *volatile *)((uint8_t *)entry + 0x18);
#endif
        CHECK(still_base == (void *)c->target);
    }
    (void)stop;
}

static void test_ldr_enumerate_reentrant_free(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    LdrEnumerateLoadedModules_t pEnum =
        (LdrEnumerateLoadedModules_t)(void *)GetProcAddress(ntdll, "LdrEnumerateLoadedModules");
    CHECK(pEnum != NULL);
    if (!pEnum) return;

    for (int round = 0; round < 5; round++) {
        HMODULE h = LoadLibraryA("unload_dep.dll");
        CHECK(h != NULL);
        if (!h) return;

        ldr_enum_ctx ctx = { h, 0, 0, 0 };
        NTSTATUS st = pEnum(0, ldr_enum_cb, &ctx);
        CHECK(st == 0);
        CHECK(ctx.saw_target == 1);
        CHECK(ctx.freed_ok == 1);
        CHECK(ctx.count >= 2);
        /* After LdrEnumerateLoadedModules returns, the pinned ref was released and unload_dep.dll is unloaded */
        CHECK(GetModuleHandleA("unload_dep.dll") == NULL);
    }
}

/* ================================================================ 5. Threadpool cancel_queued reap & done_event */
typedef struct {
    HANDLE gate;
    HANDLE started;
} tp_blocker_ctx;

static VOID CALLBACK tp_blocker_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx_p, PTP_WORK work)
{
    (void)inst; (void)work;
    tp_blocker_ctx *c = (tp_blocker_ctx *)ctx_p;
    SetEvent(c->started);
    WaitForSingleObject(c->gate, 5000);
}

static VOID CALLBACK tp_never_run_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx_p, PTP_WORK work)
{
    (void)inst; (void)work;
    volatile LONG *cnt = (volatile LONG *)ctx_p;
    InterlockedIncrement(cnt);
}

static VOID CALLBACK tq_timer_cb(PVOID param, BOOLEAN fired)
{
    (void)fired;
    volatile LONG *cnt = (volatile LONG *)param;
    InterlockedIncrement(cnt);
}

static void test_threadpool_cancel_close(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL);
    if (!pool) return;
    SetThreadpoolThreadMaximum(pool, 1);
    CHECK(SetThreadpoolThreadMinimum(pool, 1));

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);

    /* Deterministic cancel_queued reap test: hold the sole pool worker in blocker so w's 4 queued
     * jobs cannot run, mark w ST_CLOSED via CloseThreadpoolWork(w) (still alive because queued==4),
     * then cancel_queued(w) via WaitForThreadpoolWorkCallbacks(w, TRUE) must drop queued to 0,
     * reap w cleanly without leaking or touching freed memory afterwards. */
    for (int round = 0; round < 40; round++) {
        tp_blocker_ctx bctx;
        bctx.gate = CreateEventW(NULL, TRUE, FALSE, NULL);
        bctx.started = CreateEventW(NULL, TRUE, FALSE, NULL);
        volatile LONG ran_canceled = 0;

        PTP_WORK blocker = CreateThreadpoolWork(tp_blocker_cb, &bctx, &env);
        PTP_WORK w = CreateThreadpoolWork(tp_never_run_cb, (PVOID)&ran_canceled, &env);
        CHECK(blocker != NULL && w != NULL);

        SubmitThreadpoolWork(blocker);
        CHECK(WaitForSingleObject(bctx.started, 5000) == WAIT_OBJECT_0);

        for (int k = 0; k < 4; k++) SubmitThreadpoolWork(w);
        CloseThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, TRUE);
        CHECK(ran_canceled == 0);

        SetEvent(bctx.gate);
        WaitForThreadpoolWorkCallbacks(blocker, FALSE);
        CloseThreadpoolWork(blocker);
        CloseHandle(bctx.gate);
        CloseHandle(bctx.started);
    }

    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);

    /* DeleteTimerQueueTimer with completion event must always signal done_event */
    HANDLE tq = CreateTimerQueue();
    CHECK(tq != NULL);
    if (tq) {
        for (int round = 0; round < 30; round++) {
            volatile LONG hits = 0;
            HANDLE tm = NULL;
            HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(CreateTimerQueueTimer(&tm, tq, tq_timer_cb, (PVOID)&hits, 1, 1, 0));
            Sleep(round % 3);
            BOOL ok = DeleteTimerQueueTimer(tq, tm, done);
            if (!ok) {
                CHECK(GetLastError() == ERROR_IO_PENDING);
                CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0);
            }
            CloseHandle(done);
        }
        CHECK(DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE));
    }
}

/* ================================================================ 6. Fault handler + SuspendThread stress */
static volatile LONG g_guard_hits = 0;
static volatile void *g_guard_page = NULL;

static LONG CALLBACK guard_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION &&
        g_guard_page != NULL) {
        uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t gp = (uintptr_t)g_guard_page;
        if (fa >= gp && fa < gp + 4096) {
            InterlockedIncrement(&g_guard_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    volatile DWORD *page;
    volatile LONG *done, *suspended;
} fault_worker_arg;

static DWORD WINAPI fault_worker_thread(LPVOID p)
{
    fault_worker_arg *a = (fault_worker_arg *)p;
    for (int i = 0; i < 400; i++) {
        /* the second half races with a caller that suspends: nothing else keeps this thread from ending before the first one */
        for (int w = 0; i == 200 && w < 10000 && !InterlockedCompareExchange(a->suspended, 0, 0); w++) Sleep(1);
        DWORD old = 0;
        VirtualProtect((LPVOID)a->page, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
        DWORD v = *a->page;
        *a->page = v + 1;
    }
    InterlockedExchange(a->done, 1);
    return 0;
}

static void test_fault_handler_suspend_race(void)
{
    DWORD *page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL);
    if (!page) return;
    *page = 0;
    g_guard_hits = 0;
    g_guard_page = page;

    PVOID veh = AddVectoredExceptionHandler(1, guard_veh);
    CHECK(veh != NULL);

    volatile LONG done = 0, suspended = 0;
    fault_worker_arg arg = { page, &done, &suspended };
    HANDLE th = CreateThread(NULL, 0, fault_worker_thread, &arg, 0, NULL);
    CHECK(th != NULL);

    int susp_ok = 0;
    while (!InterlockedCompareExchange(&done, 0, 0)) {
        DWORD sc = SuspendThread(th);
        if (sc != (DWORD)-1) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_CONTROL;
            GetThreadContext(th, &ctx);
            ResumeThread(th);
            susp_ok++;
            InterlockedExchange(&suspended, 1);
            if ((susp_ok & 7) == 7) Sleep(1);
        }
        SwitchToThread();
    }

    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    CloseHandle(th);
    RemoveVectoredExceptionHandler(veh);
    g_guard_page = NULL;

    CHECK(*page == 400);
    CHECK(g_guard_hits == 400);
    CHECK(susp_ok > 0);
    VirtualFree(page, 0, MEM_RELEASE);
}

int main(void)
{
    test_cow_writecopy_concurrent();
    test_set_thread_description_race();
    test_fls_concurrent();
    test_ldr_enumerate_reentrant_free();
    test_threadpool_cancel_close();
    test_fault_handler_suspend_race();

    if (g_fails) {
        printf("WAVE_847 FAIL (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("WAVE_847 OK\n");
    return 0;
}
