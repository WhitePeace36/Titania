/*
 * Wave 1350 regression test: Pass-5C Signal/Stack/Fiber/VM/Loader + Remaining Core Siblings
 *
 * Covers:
 *  - SIB5C-1 (src/writewatch.cpp): NtGetWriteWatch stages outputs under ww_lock and copies
 *    fault-safely outside ww_lock (both <=256 stack-staged and >256 heap-staged, RO buffer
 *    STATUS_ACCESS_VIOLATION, concurrent VirtualProtect vs NtGetWriteWatch no AB-BA deadlock).
 *  - SIB5C-3 (src/fiber.cpp): ConvertFiberToThread on a CreateFiber stack removes f from
 *    live_fibers (so stale DeleteFiber(f) does NOT unmap the running thread's stack), preserves
 *    ActCtx, supports re-conversion, and unmaps the adopted stack only after thread exit.
 *  - SIB5C-4 (src/process_suspend.cpp): main_thread exiting while on a CreateFiber stack pivots
 *    onto a scratch stack before tt_thread_finished/pause() so DeleteFiber(f) cannot crash it.
 *  - SIB5C-5 & SIB5C-6 (src/process_suspend.cpp): deferred termination under active syscalls and
 *    pe_arm/tt_pe_ret_apply SetThreadContext across returns.
 *  - SIB5C-8 (src/fiber.cpp, src/seh.cpp): cross-thread fiber migration on x64 does not corrupt
 *    or leak SYSSTACK/NTB watermarks or park counts.
 *  - SIB5C-9 (src/kernel32_vm.cpp): cow_fault_locked uses fault-safe tt_seh_safe_read on
 *    FILE_MAP_READ -> VirtualProtect(PAGE_WRITECOPY) file-backed views.
 *  - SIB5C-10 (src/seh.cpp, src/seh32.cpp): RtlCaptureStackBackTrace / RtlWalkFrameChain inside a
 *    STATUS_STACK_OVERFLOW handler walks multiple frames below TEB_StackLimit.
 *  - SIB5C-11 (src/loader_api.cpp): finish_unload re-verifies dep is still live before
 *    release_and_collect(dep) when an earlier dep's DLL_PROCESS_DETACH unloads a later dep
 *    (verified under TITANIA_LOADER_POISON=1).
 *  - SIB3-B2 (src/process.cpp): nested ExitThread from FLS callback during thread teardown exits
 *    cleanly without infinite siglongjmp recursion or killing the process.
 *  - SIB3-B3 (src/process.cpp): START_KILLED (suspended + TerminateThread) exits cleanly.
 *  - SIB4-B1 (src/kernel32_vm.cpp): vm_mapped_views / vm_mapped_refs dynamically grow past 64.
 *  - SIB4-B3 (src/kernel32_vm.cpp): AWE region allocation/free tracks awe_gen via rstore/rload.
 *  - SIB-L1 (src/process.cpp) + BO4 cold-path diag (src/kernel32_vm.cpp): lock-free munmap TEB
 *    check under TITANIA_DEBUG=1 and vp sleep-g-scan / vp sleep-g-load[0] dump on x64.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtGetWriteWatch_t)(HANDLE, ULONG, PVOID, SIZE_T, PVOID *, ULONG_PTR *, PULONG);
typedef USHORT (WINAPI *pRtlCaptureStackBackTrace_t)(ULONG, ULONG, PVOID *, PULONG);

/* ================================================================== SIB5C-1: NtGetWriteWatch */

static volatile LONG g_ww_stop = 0;
static void **g_ww_race_addrs = NULL;

static DWORD WINAPI ww_prot_racer(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_ww_stop, 0, 0)) {
        DWORD old = 0;
        VirtualProtect(g_ww_race_addrs, 4096, PAGE_READONLY, &old);
        VirtualProtect(g_ww_race_addrs, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_writewatch(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtGetWriteWatch_t pNtGWW = (pNtGetWriteWatch_t)(void *)GetProcAddress(ntdll, "NtGetWriteWatch");
    CHECK(pNtGWW != NULL, "NtGetWriteWatch export");
    if (!pNtGWW) return;

    /* Invalid/RO output pointers must fail cleanly with STATUS_ACCESS_VIOLATION */
    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_pg != NULL, "VirtualAlloc RO page");
    if (ro_pg) {
        ULONG_PTR cnt = 4;
        ULONG gran = 0;
        NTSTATUS st = pNtGWW(GetCurrentProcess(), 0, ro_pg, 4096, (void **)ro_pg, &cnt, &gran);
        CHECK(st == (NTSTATUS)0xC0000005, "RO addrs st=0x%08lx", (unsigned long)st);
        st = pNtGWW(GetCurrentProcess(), 0, ro_pg, 4096, (void **)ro_pg, (ULONG_PTR *)ro_pg, &gran);
        CHECK(st == (NTSTATUS)0xC0000005, "RO count st=0x%08lx", (unsigned long)st);
        VirtualFree(ro_pg, 0, MEM_RELEASE);
    }

    /* 512-page MEM_WRITE_WATCH buffer (> 256 exercises heap-staged path) */
    const SIZE_T npages = 512;
    uint8_t *buf = (uint8_t *)VirtualAlloc(NULL, npages * 4096,
                                           MEM_COMMIT | MEM_RESERVE | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!buf) {
        /* Host kernel without UFFD_FEATURE_WP_ASYNC returns ERROR_NOT_SUPPORTED */
        CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "MEM_WRITE_WATCH unexpected err=%lu", (unsigned long)GetLastError());
        return;
    }

    void **addrs = (void **)VirtualAlloc(NULL, npages * sizeof(void *), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(addrs != NULL, "VirtualAlloc addrs");
    if (addrs) {
        for (SIZE_T i = 0; i < 300; i++) buf[i * 4096] = (uint8_t)(i + 1);
        ULONG_PTR cnt = npages;
        ULONG gran = 0;
        NTSTATUS st = pNtGWW(GetCurrentProcess(), WRITE_WATCH_FLAG_RESET, buf, npages * 4096, addrs, &cnt, &gran);
        CHECK(st == 0 && cnt == 300 && gran == 4096, "300-page writewatch st=0x%lx cnt=%lu gran=%lu",
              (unsigned long)st, (unsigned long)cnt, (unsigned long)gran);
        if (st == 0 && cnt == 300) {
            int ok = 1;
            for (SIZE_T i = 0; i < 300; i++)
                if (addrs[i] != (void *)(buf + i * 4096)) { ok = 0; break; }
            CHECK(ok, "300-page writewatch addresses match");
        }
        cnt = npages;
        st = pNtGWW(GetCurrentProcess(), 0, buf, npages * 4096, addrs, &cnt, &gran);
        CHECK(st == 0 && cnt == 0, "post-reset writewatch cnt=%lu", (unsigned long)cnt);

        /* Concurrent VirtualProtect on addrs while calling NtGetWriteWatch: zero deadlock/crash */
        g_ww_race_addrs = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(g_ww_race_addrs != NULL, "VirtualAlloc race_addrs");
        if (g_ww_race_addrs) {
            InterlockedExchange(&g_ww_stop, 0);
            HANDLE th = CreateThread(NULL, 0, ww_prot_racer, NULL, 0, NULL);
            CHECK(th != NULL, "CreateThread ww_prot_racer");
            int bad_st = 0;
            for (int iter = 0; iter < 400; iter++) {
                buf[(iter & 15) * 4096] = (uint8_t)iter;
                cnt = 32;
                gran = 0;
                st = pNtGWW(GetCurrentProcess(), WRITE_WATCH_FLAG_RESET, buf, 16 * 4096,
                            g_ww_race_addrs, &cnt, &gran);
                if (st != 0 && st != (NTSTATUS)0xC0000005) bad_st++;
            }
            InterlockedExchange(&g_ww_stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(bad_st == 0, "concurrent NtGetWriteWatch unexpected status count=%d", bad_st);
            VirtualFree(g_ww_race_addrs, 0, MEM_RELEASE);
            g_ww_race_addrs = NULL;
        }
        VirtualFree(addrs, 0, MEM_RELEASE);
    }
    VirtualFree(buf, 0, MEM_RELEASE);
}

/* ================================================================== SIB5C-3: ConvertFiberToThread on CreateFiber */

struct fib3_ctx {
    void *orig_fiber;
    void *created_fiber;
    int re_convert;
    volatile LONG ok;
};

static void WINAPI fib3_proc(void *arg)
{
    struct fib3_ctx *c = (struct fib3_ctx *)arg;
    int step_ok = 1;
    if (!IsThreadAFiber()) step_ok = 0;
    if (!ConvertFiberToThread()) step_ok = 0;
    if (IsThreadAFiber()) step_ok = 0;

    /* Stale DeleteFiber on the CreateFiber pointer MUST NOT unmap our live stack! */
    DeleteFiber(c->created_fiber);

    /* Touch stack locals + call Win32 APIs to verify stack is intact */
    volatile char probe[2048];
    for (int i = 0; i < (int)sizeof probe; i++) probe[i] = (char)(i ^ 0x5A);
    (void)GetTickCount();
    for (int i = 0; i < (int)sizeof probe; i++)
        if (probe[i] != (char)(i ^ 0x5A)) { step_ok = 0; break; }

    if (c->re_convert) {
        /* Re-converting the adopted CreateFiber stack and switching back to orig_fiber */
        void *f_re = ConvertThreadToFiber(c);
        if (!f_re || !IsThreadAFiber()) step_ok = 0;
        c->created_fiber = f_re;
        InterlockedExchange(&c->ok, step_ok);
        SwitchToFiber(c->orig_fiber);
        ExitThread(0x99); /* unreachable */
    }
    InterlockedExchange(&c->ok, step_ok);
    ExitThread(0x33);
}

struct fib3_arg {
    int re_convert;
    void *parked_orig;
};

static DWORD WINAPI fib3_worker(LPVOID arg)
{
    struct fib3_arg *fa = (struct fib3_arg *)arg;
    struct fib3_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.re_convert = fa->re_convert;
    ctx.orig_fiber = ConvertThreadToFiber(&ctx);
    if (!ctx.orig_fiber) return 1;
    ctx.created_fiber = CreateFiber(0, fib3_proc, &ctx);
    if (!ctx.created_fiber) { ConvertFiberToThread(); return 2; }

    if (fa->re_convert) {
        SwitchToFiber(ctx.created_fiber);
        /* Back on orig_fiber after fib3_proc converted->re-converted->switched back */
        DeleteFiber(ctx.created_fiber);
        ConvertFiberToThread();
        return ctx.ok ? 0x44 : 3;
    }

    /* Exit directly from adopted CreateFiber stack; orig_fiber stays parked until caller deletes it */
    fa->parked_orig = ctx.orig_fiber;
    SwitchToFiber(ctx.created_fiber);
    return 4;
}

static void test_fiber_convert_createfiber(void)
{
    /* Case A: ConvertFiberToThread -> stale DeleteFiber -> re-convert -> switch back -> DeleteFiber */
    struct fib3_arg a1 = { 1, NULL };
    HANDLE h1 = CreateThread(NULL, 0, fib3_worker, &a1, 0, NULL);
    CHECK(h1 != NULL, "CreateThread fib3_reconv");
    if (h1) {
        DWORD w = WaitForSingleObject(h1, 5000);
        DWORD ec = 0;
        GetExitCodeThread(h1, &ec);
        CloseHandle(h1);
        CHECK(w == WAIT_OBJECT_0 && ec == 0x44, "fib3 re-convert w=%lu ec=0x%lx", (unsigned long)w, (unsigned long)ec);
    }

    /* Case B: ConvertFiberToThread -> stale DeleteFiber -> ExitThread directly from adopted stack */
    struct fib3_arg a2 = { 0, NULL };
    HANDLE h2 = CreateThread(NULL, 0, fib3_worker, &a2, 0, NULL);
    CHECK(h2 != NULL, "CreateThread fib3_exit");
    if (h2) {
        DWORD w = WaitForSingleObject(h2, 5000);
        DWORD ec = 0;
        GetExitCodeThread(h2, &ec);
        CloseHandle(h2);
        CHECK(w == WAIT_OBJECT_0 && ec == 0x33, "fib3 direct-exit w=%lu ec=0x%lx", (unsigned long)w, (unsigned long)ec);
        if (a2.parked_orig) DeleteFiber(a2.parked_orig);
    }
}

/* ================================================================== SIB5C-4: main_thread_exit on CreateFiber stack */

struct main_fib_exit_state {
    HANDLE main_th;
    HANDLE ready_ev;
    void *volatile main_fib;
};

static DWORD WINAPI main_fib_watcher(LPVOID arg)
{
    struct main_fib_exit_state *s = (struct main_fib_exit_state *)arg;
    WaitForSingleObject(s->ready_ev, 5000);
    DWORD w = WaitForSingleObject(s->main_th, 5000);
    DWORD ec = 0;
    GetExitCodeThread(s->main_th, &ec);
    CloseHandle(s->main_th);
    CloseHandle(s->ready_ev);
    if (w != WAIT_OBJECT_0 || ec != 77) return 11;
    /* DeleteFiber unmaps the CreateFiber stack main_thread was running on when it called ExitThread! */
    DeleteFiber(s->main_fib);
    Sleep(20);
    return 42;
}

static void WINAPI main_fib_exit_proc(void *arg)
{
    struct main_fib_exit_state *s = (struct main_fib_exit_state *)arg;
    SetEvent(s->ready_ev);
    ExitThread(77);
}

static int run_child_main_fiber_exit(void)
{
    static struct main_fib_exit_state st;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                         GetCurrentProcess(), &st.main_th, THREAD_ALL_ACCESS, FALSE, 0))
        return 10;
    st.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!st.ready_ev) return 12;
    HANDLE w = CreateThread(NULL, 0, main_fib_watcher, &st, 0, NULL);
    if (!w) return 13;
    CloseHandle(w);
    void *orig = ConvertThreadToFiber(NULL);
    if (!orig) return 14;
    void *f = CreateFiber(0, main_fib_exit_proc, &st);
    if (!f) return 15;
    st.main_fib = f;
    SwitchToFiber(f);
    return 16;
}

/* ================================================================== SIB5C-5 & SIB5C-6: suspend/term & pe_arm */

static volatile LONG g_susp_stop = 0;
static volatile LONG g_susp_iters = 0;

static DWORD WINAPI susp_busy_worker(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        MEMORY_BASIC_INFORMATION mbi;
        VirtualQuery((void *)&g_susp_iters, &mbi, sizeof mbi);
        InterlockedIncrement(&g_susp_iters);
        Sleep(0);
    }
    return 0;
}

static void test_suspend_and_term(void)
{
    /* SIB5C-5: TerminateThread while worker loops through Win32 APIs / no-suspend regions */
    for (int i = 0; i < 6; i++) {
        InterlockedExchange(&g_susp_stop, 0);
        HANDLE h = CreateThread(NULL, 0, susp_busy_worker, NULL, 0, NULL);
        CHECK(h != NULL, "CreateThread term[%d]", i);
        if (h) {
            Sleep(2);
            CHECK(TerminateThread(h, 0x55), "TerminateThread[%d]", i);
            DWORD w = WaitForSingleObject(h, 5000);
            DWORD ec = 0;
            GetExitCodeThread(h, &ec);
            CloseHandle(h);
            CHECK(w == WAIT_OBJECT_0 && ec == 0x55, "term[%d] w=%lu ec=0x%lx", i, (unsigned long)w, (unsigned long)ec);
        }
    }

    /* SIB5C-6: SuspendThread + GetThreadContext + SetThreadContext + ResumeThread across API returns */
    InterlockedExchange(&g_susp_stop, 0);
    HANDLE h = CreateThread(NULL, 0, susp_busy_worker, NULL, 0, NULL);
    CHECK(h != NULL, "CreateThread susp_ctx");
    if (h) {
        int ctx_ok = 1;
        for (int i = 0; i < 24; i++) {
            if (SuspendThread(h) == (DWORD)-1) { ctx_ok = 0; break; }
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
            if (!GetThreadContext(h, &ctx)) { ctx_ok = 0; ResumeThread(h); break; }
#ifdef _WIN64
            ctx.R10 ^= 0x1350u;
#else
            ctx.Edx ^= 0x1350u;
#endif
            if (!SetThreadContext(h, &ctx)) { ctx_ok = 0; ResumeThread(h); break; }
            if (ResumeThread(h) == (DWORD)-1) { ctx_ok = 0; break; }
            Sleep(0);
        }
        InterlockedExchange(&g_susp_stop, 1);
        DWORD w = WaitForSingleObject(h, 5000);
        CloseHandle(h);
        CHECK(ctx_ok && w == WAIT_OBJECT_0, "pe_arm/tt_pe_ret_apply ctx_ok=%d w=%lu", ctx_ok, (unsigned long)w);
    }
}

/* ================================================================== SIB5C-8: Cross-thread fiber migration */

struct mig_state {
    void *volatile shared_fiber;
    void *volatile ret_fiber;
    HANDLE ev_hand_to_b;
    HANDLE ev_b_done;
    volatile LONG step;
    volatile LONG ok;
};

static void WINAPI mig_fiber_proc(void *arg)
{
    struct mig_state *m = (struct mig_state *)arg;
    /* Step 1 on Thread A: call Win32/ntdll APIs, then yield back to Thread A */
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery(m, &mbi, sizeof mbi);
    InterlockedExchange(&m->step, 1);
    SwitchToFiber(m->ret_fiber);

    /* Step 2 resumed on Thread B (different thread from parking owner Thread A!) */
    VirtualQuery(m, &mbi, sizeof mbi);
    InterlockedExchange(&m->step, 2);
    SwitchToFiber(m->ret_fiber);
    ExitThread(0);
}

static DWORD WINAPI mig_thread_b(LPVOID arg)
{
    struct mig_state *m = (struct mig_state *)arg;
    WaitForSingleObject(m->ev_hand_to_b, 5000);
    void *fb = ConvertThreadToFiber(NULL);
    if (!fb) return 1;
    m->ret_fiber = fb;
    SwitchToFiber(m->shared_fiber);
    int good = (InterlockedCompareExchange(&m->step, 0, 0) == 2);
    ConvertFiberToThread();
    if (good) InterlockedIncrement(&m->ok);
    SetEvent(m->ev_b_done);
    return good ? 0 : 2;
}

static DWORD WINAPI mig_thread_a(LPVOID arg)
{
    struct mig_state *m = (struct mig_state *)arg;
    void *fa = ConvertThreadToFiber(NULL);
    if (!fa) return 1;
    void *fmig = CreateFiber(0, mig_fiber_proc, m);
    if (!fmig) { ConvertFiberToThread(); return 2; }
    m->shared_fiber = fmig;
    m->ret_fiber = fa;
    SwitchToFiber(fmig);
    int good = (InterlockedCompareExchange(&m->step, 0, 0) == 1);
    /* Hand fmig over to Thread B */
    SetEvent(m->ev_hand_to_b);
    WaitForSingleObject(m->ev_b_done, 5000);
    /* Reclaim/exercise Thread A's own fiber switch & teardown after cross-thread resume */
    DeleteFiber(fmig);
    ConvertFiberToThread();
    if (good) InterlockedIncrement(&m->ok);
    return good ? 0 : 3;
}

static void test_fiber_cross_thread_migration(void)
{
    struct mig_state m;
    memset(&m, 0, sizeof m);
    m.ev_hand_to_b = CreateEventA(NULL, TRUE, FALSE, NULL);
    m.ev_b_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE tb = CreateThread(NULL, 0, mig_thread_b, &m, 0, NULL);
    HANDLE ta = CreateThread(NULL, 0, mig_thread_a, &m, 0, NULL);
    CHECK(ta && tb, "CreateThread migration");
    if (ta) { WaitForSingleObject(ta, 5000); CloseHandle(ta); }
    if (tb) { WaitForSingleObject(tb, 5000); CloseHandle(tb); }
    CloseHandle(m.ev_hand_to_b);
    CloseHandle(m.ev_b_done);
    CHECK(m.ok == 2, "cross-thread fiber migration ok=%ld", (long)m.ok);
}

/* ================================================================== SIB5C-9: COW fault on FILE_MAP_READ -> PAGE_WRITECOPY */

static void test_cow_file_view(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(sizeof dir, dir) > 0, "GetTempPathA");
    CHECK(GetTempFileNameA(dir, "w13", 0, path) != 0, "GetTempFileNameA");

    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA COW");
    if (hf == INVALID_HANDLE_VALUE) return;

    uint8_t init[8192];
    memset(init, 0x5A, sizeof init);
    DWORD wr = 0;
    CHECK(WriteFile(hf, init, sizeof init, &wr, NULL) && wr == sizeof init, "WriteFile COW");

    HANDLE hm = CreateFileMappingA(hf, NULL, PAGE_READWRITE, 0, sizeof init, NULL);
    CHECK(hm != NULL, "CreateFileMappingA COW");
    if (hm) {
        /* Map with FILE_MAP_READ so alloc_prot is PAGE_READONLY (already_private == false in cow_fault_locked) */
        uint8_t *view = (uint8_t *)MapViewOfFile(hm, FILE_MAP_READ, 0, 0, sizeof init);
        CHECK(view != NULL, "MapViewOfFile FILE_MAP_READ");
        if (view) {
            DWORD oldp = 0;
            BOOL vp = VirtualProtect(view, sizeof init, PAGE_WRITECOPY, &oldp);
            CHECK(vp, "VirtualProtect(PAGE_WRITECOPY) err=%lu", (unsigned long)GetLastError());
            if (vp) {
                view[0] = 0xA5;
                CHECK(view[0] == 0xA5 && view[1] == 0x5A, "COW write data intact");
                /* Backing file must remain untouched (0x5A) */
                uint8_t rd[4] = { 0 };
                DWORD got = 0;
                SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                ReadFile(hf, rd, sizeof rd, &got, NULL);
                CHECK(got == 4 && rd[0] == 0x5A, "COW did not modify backing file (rd[0]=0x%02x)", rd[0]);
            }
            UnmapViewOfFile(view);
        }
        CloseHandle(hm);
    }
    CloseHandle(hf);
    DeleteFileA(path);
}

/* ================================================================== SIB5C-10: RtlCaptureStackBackTrace in STATUS_STACK_OVERFLOW */

static DWORD g_so_tid = 0;
static volatile LONG g_so_caught = 0;
static volatile LONG g_so_frames = 0;
static pRtlCaptureStackBackTrace_t g_pRtlCaptureSBT = NULL;
static uintptr_t g_so_recover_sp = 0;
static uintptr_t g_so_recover_bp = 0;

static void __attribute__((noreturn, noinline)) so_recover_exit(void)
{
    ExitThread(0x50);
}

static LONG WINAPI so_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_so_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != STATUS_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;

    InterlockedIncrement(&g_so_caught);
    void *frames[16];
    memset(frames, 0, sizeof frames);
    USHORT n = g_pRtlCaptureSBT ? g_pRtlCaptureSBT(0, 16, frames, NULL) : 0;
    InterlockedExchange(&g_so_frames, (LONG)n);

    /* Redirect execution cleanly to so_recover_exit on the safe saved SP */
#ifdef _WIN64
    ep->ContextRecord->Rsp = (DWORD64)((g_so_recover_sp - 0x40u) & ~(uintptr_t)15u) - 8u;
    ep->ContextRecord->Rbp = (DWORD64)g_so_recover_bp;
    ep->ContextRecord->Rip = (DWORD64)(uintptr_t)&so_recover_exit;
#else
    ep->ContextRecord->Esp = (DWORD)(((g_so_recover_sp - 0x40u) & ~(uintptr_t)15u) - 4u);
    ep->ContextRecord->Ebp = (DWORD)g_so_recover_bp;
    ep->ContextRecord->Eip = (DWORD)(uintptr_t)&so_recover_exit;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static volatile int g_so_sink = 0;
static volatile int g_so_max_depth = 100000;
static int __attribute__((noinline)) so_recurse(int depth)
{
    volatile char pad[4096];
    pad[0] = (char)depth;
    pad[4095] = (char)(depth ^ 0x55);
    g_so_sink += pad[0] + pad[4095];
    if (depth >= g_so_max_depth) return (int)pad[0];
    int r = so_recurse(depth + 1);
    return r + (int)pad[0];
}

static DWORD WINAPI so_worker(LPVOID arg)
{
    (void)arg;
    g_so_tid = GetCurrentThreadId();
    volatile uintptr_t anchor = 0;
    g_so_recover_sp = (uintptr_t)&anchor;
    g_so_recover_bp = (uintptr_t)__builtin_frame_address(0);
    so_recurse(1);
    return 0xFF;
}

static void test_stack_overflow_backtrace(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    g_pRtlCaptureSBT = (pRtlCaptureStackBackTrace_t)(void *)GetProcAddress(ntdll, "RtlCaptureStackBackTrace");
    CHECK(g_pRtlCaptureSBT != NULL, "RtlCaptureStackBackTrace export");
    if (!g_pRtlCaptureSBT) return;

    InterlockedExchange(&g_so_caught, 0);
    InterlockedExchange(&g_so_frames, 0);
    PVOID veh = AddVectoredExceptionHandler(1, so_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HANDLE h = CreateThread(NULL, 256 * 1024, so_worker, NULL, 0, NULL);
    CHECK(h != NULL, "CreateThread so_worker");
    if (h) {
        DWORD w = WaitForSingleObject(h, 10000);
        DWORD ec = 0;
        GetExitCodeThread(h, &ec);
        CloseHandle(h);
        CHECK(w == WAIT_OBJECT_0 && ec == 0x50, "so_worker w=%lu ec=0x%lx", (unsigned long)w, (unsigned long)ec);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    CHECK(g_so_caught == 1, "STATUS_STACK_OVERFLOW caught=%ld", (long)g_so_caught);
    CHECK(g_so_frames >= 2, "RtlCaptureStackBackTrace inside stack-overflow handler got %ld frames (expected >= 2)",
          (long)g_so_frames);
}

/* ================================================================== SIB5C-11: finish_unload dep UAF under POISON */

static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* Build a minimal 1-section PE32/PE32+ DLL in a 0x2000-byte file:
 *   0x000..0x200: DOS + NT + 1 section header (.text at RVA 0x1000, raw 0x200, size 0x1000, RWE)
 *   0x200..0x1200 (RVA 0x1000..0x2000):
 *     0x1000: DllMain
 *     0x1080: exported dummy_fn (`ret`)
 *     0x1100: Export Directory (if export_name != NULL)
 *     0x1200: Import Directory + thunks + strings (up to 2 imported DLLs, 1-2 funcs each)
 */
static int write_tiny_dll(const char *path,
                          const char *export_name,
                          const char *imp1_dll, const char *imp1_fn1, const char *imp1_fn2,
                          const char *imp2_dll, const char *imp2_fn1,
                          const char *detach_free_target)
{
    uint8_t buf[0x1200];
    memset(buf, 0, sizeof buf);
    /* DOS header */
    buf[0] = 'M'; buf[1] = 'Z';
    wr32(buf + 0x3C, 0x80);
    /* PE signature + COFF header */
    uint8_t *nt = buf + 0x80;
    memcpy(nt, "PE\0\0", 4);
#ifdef _WIN64
    wr16(nt + 4, 0x8664); /* IMAGE_FILE_MACHINE_AMD64 */
    wr16(nt + 6, 1);      /* NumberOfSections */
    wr16(nt + 20, 0xF0);  /* SizeOfOptionalHeader */
    wr16(nt + 22, 0x2022);/* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
    uint8_t *opt = nt + 24;
    wr16(opt + 0, 0x20B); /* PE32+ */
    wr32(opt + 16, 0x1000); /* AddressOfEntryPoint */
    wr64(opt + 24, 0x180000000ULL);
    wr32(opt + 32, 0x1000); /* SectionAlignment */
    wr32(opt + 36, 0x200);  /* FileAlignment */
    wr16(opt + 48, 6);      /* MajorSubsystemVersion */
    wr32(opt + 56, 0x2000); /* SizeOfImage */
    wr32(opt + 60, 0x200);  /* SizeOfHeaders */
    wr16(opt + 68, 3);      /* CUI */
    wr16(opt + 70, 0x0160); /* DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA */
    wr32(opt + 108, 16);    /* NumberOfRvaAndSizes */
    uint8_t *dd = opt + 112;
    uint8_t *sec = opt + 0xF0;
#else
    wr16(nt + 4, 0x014C); /* IMAGE_FILE_MACHINE_I386 */
    wr16(nt + 6, 1);
    wr16(nt + 20, 0xE0);
    wr16(nt + 22, 0x2102);/* EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL */
    uint8_t *opt = nt + 24;
    wr16(opt + 0, 0x10B); /* PE32 */
    wr32(opt + 16, 0x1000);
    wr32(opt + 28, 0x10000000u);
    wr32(opt + 32, 0x1000);
    wr32(opt + 36, 0x200);
    wr16(opt + 48, 6);
    wr32(opt + 56, 0x2000);
    wr32(opt + 60, 0x200);
    wr16(opt + 68, 3);
    wr16(opt + 70, 0x0140); /* DYNAMIC_BASE | NX_COMPAT */
    wr32(opt + 92, 16);
    uint8_t *dd = opt + 96;
    uint8_t *sec = opt + 0xE0;
#endif
    memcpy(sec, ".text\0\0\0", 8);
    wr32(sec + 8, 0x1000);  /* VirtualSize */
    wr32(sec + 12, 0x1000); /* VirtualAddress */
    wr32(sec + 16, 0x1000); /* SizeOfRawData */
    wr32(sec + 20, 0x200);  /* PointerToRawData */
    wr32(sec + 36, 0xE0000060u); /* CODE | INIT_DATA | EXEC | READ | WRITE */

    uint8_t *rva = buf + 0x200 - 0x1000; /* rva + X writes to RVA X */
    /* Exported function at RVA 0x1080: ret */
    rva[0x1080] = 0xC3;

    /* Export directory at RVA 0x1100 */
    if (export_name) {
        wr32(dd + 0, 0x1100);
        wr32(dd + 4, 0x80);
        uint32_t ed = 0x1100;
        wr32(rva + ed + 12, 0x1160); /* Name */
        wr32(rva + ed + 16, 1);      /* Base */
        wr32(rva + ed + 20, 1);      /* NumberOfFunctions */
        wr32(rva + ed + 24, 1);      /* NumberOfNames */
        wr32(rva + ed + 28, 0x1130); /* AddressOfFunctions */
        wr32(rva + ed + 32, 0x1138); /* AddressOfNames */
        wr32(rva + ed + 36, 0x1140); /* AddressOfNameOrdinals */
        wr32(rva + 0x1130, 0x1080);
        wr32(rva + 0x1138, 0x1148);
        wr16(rva + 0x1140, 0);
        strcpy((char *)(rva + 0x1148), export_name);
        strcpy((char *)(rva + 0x1160), "tiny.dll");
    }

    /* Import directory at RVA 0x1200 (IAT slots at 0x1300..0x1330, strings at 0x1400+) */
    uint32_t str_cur = 0x1400;
    int nimp = 0;
    if (imp1_dll) {
        uint32_t d = 0x1200 + (uint32_t)nimp * 20;
        uint32_t ilt = 0x1280, iat = 0x1300;
        uint32_t dll_rva = str_cur;
        strcpy((char *)(rva + str_cur), imp1_dll); str_cur += (uint32_t)strlen(imp1_dll) + 2;
        str_cur = (str_cur + 1) & ~1u;
        uint32_t fn1_rva = str_cur;
        wr16(rva + str_cur, 0); strcpy((char *)(rva + str_cur + 2), imp1_fn1);
        str_cur += 2 + (uint32_t)strlen(imp1_fn1) + 2; str_cur = (str_cur + 1) & ~1u;
        wr32(rva + d + 0, ilt);
        wr32(rva + d + 12, dll_rva);
        wr32(rva + d + 16, iat);
#ifdef _WIN64
        wr64(rva + ilt, fn1_rva); wr64(rva + iat, fn1_rva);
#else
        wr32(rva + ilt, fn1_rva); wr32(rva + iat, fn1_rva);
#endif
        if (imp1_fn2) {
            uint32_t fn2_rva = str_cur;
            wr16(rva + str_cur, 0); strcpy((char *)(rva + str_cur + 2), imp1_fn2);
            str_cur += 2 + (uint32_t)strlen(imp1_fn2) + 2; str_cur = (str_cur + 1) & ~1u;
#ifdef _WIN64
            wr64(rva + ilt + 8, fn2_rva); wr64(rva + iat + 8, fn2_rva);
#else
            wr32(rva + ilt + 4, fn2_rva); wr32(rva + iat + 4, fn2_rva);
#endif
        }
        nimp++;
    }
    if (imp2_dll) {
        uint32_t d = 0x1200 + (uint32_t)nimp * 20;
        uint32_t ilt = 0x12A0, iat = 0x1320;
        uint32_t dll_rva = str_cur;
        strcpy((char *)(rva + str_cur), imp2_dll); str_cur += (uint32_t)strlen(imp2_dll) + 2;
        str_cur = (str_cur + 1) & ~1u;
        uint32_t fn1_rva = str_cur;
        wr16(rva + str_cur, 0); strcpy((char *)(rva + str_cur + 2), imp2_fn1);
        str_cur += 2 + (uint32_t)strlen(imp2_fn1) + 2; str_cur = (str_cur + 1) & ~1u;
        wr32(rva + d + 0, ilt);
        wr32(rva + d + 12, dll_rva);
        wr32(rva + d + 16, iat);
#ifdef _WIN64
        wr64(rva + ilt, fn1_rva); wr64(rva + iat, fn1_rva);
#else
        wr32(rva + ilt, fn1_rva); wr32(rva + iat, fn1_rva);
#endif
        nimp++;
    }
    if (nimp) {
        wr32(dd + 8, 0x1200);
        wr32(dd + 12, (uint32_t)(nimp + 1) * 20);
    }

    /* DllMain at RVA 0x1000 */
    if (!detach_free_target) {
#ifdef _WIN64
        /* mov eax, 1; ret */
        static const uint8_t dm[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
#else
        /* mov eax, 1; ret 12 */
        static const uint8_t dm[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };
#endif
        memcpy(rva + 0x1000, dm, sizeof dm);
    } else {
        /* Target DLL name at RVA 0x1050; IAT[0]=GetModuleHandleA (0x1300), IAT[1]=FreeLibrary (0x1308/0x1304) */
        strcpy((char *)(rva + 0x1050), detach_free_target);
#ifdef _WIN64
        /*
         * 0x1000: 85 D2                    test edx, edx          (reason == DLL_PROCESS_DETACH?)
         * 0x1002: 75 21                    jnz +0x21 (-> 0x1025)
         * 0x1004: 48 83 EC 28              sub rsp, 0x28
         * 0x1008: 48 8D 0D 41 00 00 00     lea rcx, [rip + 0x41]  (0x100F + 0x41 = 0x1050)
         * 0x100F: FF 15 EB 02 00 00        call [rip + 0x2EB]     (0x1015 + 0x2EB = 0x1300 GetModuleHandleA)
         * 0x1015: 48 85 C0                 test rax, rax
         * 0x1018: 74 09                    jz +9 (-> 0x1023)
         * 0x101A: 48 89 C1                 mov rcx, rax
         * 0x101D: FF 15 E5 02 00 00        call [rip + 0x2E5]     (0x1023 + 0x2E5 = 0x1308 FreeLibrary)
         * 0x1023: 48 83 C4 28              add rsp, 0x28
         * 0x1027: B8 01 00 00 00           mov eax, 1
         * 0x102C: C3                       ret
         */
        static const uint8_t dm[] = {
            0x85, 0xD2,
            0x75, 0x23,
            0x48, 0x83, 0xEC, 0x28,
            0x48, 0x8D, 0x0D, 0x41, 0x00, 0x00, 0x00,
            0xFF, 0x15, 0xEB, 0x02, 0x00, 0x00,
            0x48, 0x85, 0xC0,
            0x74, 0x09,
            0x48, 0x89, 0xC1,
            0xFF, 0x15, 0xE5, 0x02, 0x00, 0x00,
            0x48, 0x83, 0xC4, 0x28,
            0xB8, 0x01, 0x00, 0x00, 0x00,
            0xC3
        };
        memcpy(rva + 0x1000, dm, sizeof dm);
#else
        /* Position-independent i386 DllMain(hinst, reason, reserved):
         * 0x1000: 83 7C 24 08 00           cmp dword ptr [esp+8], 0
         * 0x1005: 75 21                    jnz +0x21 (-> 0x1028)
         * 0x1007: 53                       push ebx
         * 0x1008: E8 00 00 00 00           call +0
         * 0x100D: 5B                       pop ebx                (ebx = base + 0x100D)
         * 0x100E: 8D 43 43                 lea eax, [ebx + 0x43]  (0x100D + 0x43 = 0x1050)
         * 0x1011: 50                       push eax
         * 0x1012: FF 93 F3 02 00 00        call [ebx + 0x2F3]     (0x100D + 0x2F3 = 0x1300 GetModuleHandleA)
         * 0x1018: 85 C0                    test eax, eax
         * 0x101A: 74 07                    jz +7 (-> 0x1023)
         * 0x101C: 50                       push eax
         * 0x101D: FF 93 F7 02 00 00        call [ebx + 0x2F7]     (0x100D + 0x2F7 = 0x1304 FreeLibrary)
         * 0x1023: 5B                       pop ebx
         * 0x1024: B8 01 00 00 00           mov eax, 1
         * 0x1029: C2 0C 00                 ret 12
         */
        static const uint8_t dm[] = {
            0x83, 0x7C, 0x24, 0x08, 0x00,
            0x75, 0x1D,
            0x53,
            0xE8, 0x00, 0x00, 0x00, 0x00,
            0x5B,
            0x8D, 0x43, 0x43,
            0x50,
            0xFF, 0x93, 0xF3, 0x02, 0x00, 0x00,
            0x85, 0xC0,
            0x74, 0x07,
            0x50,
            0xFF, 0x93, 0xF7, 0x02, 0x00, 0x00,
            0x5B,
            0xB8, 0x01, 0x00, 0x00, 0x00,
            0xC2, 0x0C, 0x00
        };
        memcpy(rva + 0x1000, dm, sizeof dm);
#endif
    }

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, sizeof buf, &wr, NULL) && wr == sizeof buf;
    CloseHandle(hf);
    return ok ? 1 : 0;
}

static int run_child_loader_uaf(void)
{
    char dir[MAX_PATH], sub[MAX_PATH], p_dep2[MAX_PATH], p_dep1[MAX_PATH], p_top[MAX_PATH];
    if (!GetTempPathA(sizeof dir, dir)) return 10;
    snprintf(sub, sizeof sub, "%sw1350_ldr_%lu", dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(sub, NULL);
    snprintf(p_dep2, sizeof p_dep2, "%s\\w1350_dep2.dll", sub);
    snprintf(p_dep1, sizeof p_dep1, "%s\\w1350_dep1.dll", sub);
    snprintf(p_top, sizeof p_top, "%s\\w1350_top.dll", sub);

    int ok = write_tiny_dll(p_dep2, "dep2_fn", NULL, NULL, NULL, NULL, NULL, NULL) &&
             write_tiny_dll(p_dep1, "dep1_fn", "kernel32.dll", "GetModuleHandleA", "FreeLibrary",
                            NULL, NULL, "w1350_dep2.dll") &&
             write_tiny_dll(p_top, "top_fn", "w1350_dep1.dll", "dep1_fn", NULL,
                            "w1350_dep2.dll", "dep2_fn", NULL);
    if (!ok) return 11;

    HMODULE htop = LoadLibraryExA(p_top, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!htop) return 12;
    /* Both dep1 and dep2 must be loaded */
    if (!GetModuleHandleA("w1350_dep1.dll") || !GetModuleHandleA("w1350_dep2.dll")) {
        FreeLibrary(htop);
        return 13;
    }
    /* FreeLibrary(htop): dep1's DLL_PROCESS_DETACH calls FreeLibrary(dep2), unloading & poisoning dep2
     * BEFORE finish_unload(htop) reaches dep2 in its deps vector! */
    BOOL fl = FreeLibrary(htop);
    int still_loaded = (GetModuleHandleA("w1350_top.dll") != NULL ||
                        GetModuleHandleA("w1350_dep1.dll") != NULL ||
                        GetModuleHandleA("w1350_dep2.dll") != NULL);
    DeleteFileA(p_top);
    DeleteFileA(p_dep1);
    DeleteFileA(p_dep2);
    RemoveDirectoryA(sub);
    return (fl && !still_loaded) ? 0 : 14;
}

/* ================================================================== SIB3-B2 & SIB3-B3: Nested ExitThread + START_KILLED FLS */

static DWORD g_fls_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g_fls_nested_calls = 0;

static void WINAPI nested_exit_fls_cb(PVOID val)
{
    if (val == (PVOID)(uintptr_t)0x1350u) {
        InterlockedIncrement(&g_fls_nested_calls);
        ExitThread(0xBEEF);
    }
}

static DWORD WINAPI fls_nested_worker(LPVOID arg)
{
    int use_exit = (int)(intptr_t)arg;
    FlsSetValue(g_fls_slot, (PVOID)(uintptr_t)0x1350u);
    if (use_exit) ExitThread(0x11);
    return 0x22;
}

static DWORD WINAPI suspended_dummy_worker(LPVOID arg)
{
    (void)arg;
    return 0x77;
}

static void test_teardown_and_start_killed(void)
{
    g_fls_slot = FlsAlloc(nested_exit_fls_cb);
    CHECK(g_fls_slot != FLS_OUT_OF_INDEXES, "FlsAlloc");
    if (g_fls_slot != FLS_OUT_OF_INDEXES) {
        InterlockedExchange(&g_fls_nested_calls, 0);
        for (int mode = 0; mode < 2; mode++) {
            HANDLE h = CreateThread(NULL, 0, fls_nested_worker, (LPVOID)(intptr_t)mode, 0, NULL);
            CHECK(h != NULL, "CreateThread fls_nested[%d]", mode);
            if (h) {
                DWORD w = WaitForSingleObject(h, 5000);
                CloseHandle(h);
                CHECK(w == WAIT_OBJECT_0, "fls_nested[%d] w=%lu", mode, (unsigned long)w);
            }
        }
        CHECK(g_fls_nested_calls == 2, "fls nested ExitThread ran %ld times (expected 2)",
              (long)g_fls_nested_calls);
        FlsFree(g_fls_slot);
        g_fls_slot = FLS_OUT_OF_INDEXES;
    }

    /* SIB3-B3: START_KILLED (CREATE_SUSPENDED + TerminateThread) exits cleanly */
    for (int i = 0; i < 8; i++) {
        HANDLE h = CreateThread(NULL, 0, suspended_dummy_worker, NULL, CREATE_SUSPENDED, NULL);
        CHECK(h != NULL, "CreateThread suspended[%d]", i);
        if (h) {
            CHECK(TerminateThread(h, 0x66), "TerminateThread suspended[%d]", i);
            DWORD w = WaitForSingleObject(h, 5000);
            DWORD ec = 0;
            GetExitCodeThread(h, &ec);
            CloseHandle(h);
            CHECK(w == WAIT_OBJECT_0 && ec == 0x66, "suspended killed[%d] w=%lu ec=0x%lx",
                  i, (unsigned long)w, (unsigned long)ec);
        }
    }
}

/* ================================================================== SIB4-B1 & SIB4-B3: Mapped views growth + AWE */

static void test_mapped_views_and_awe(void)
{
    /* SIB4-B1: > 64 simultaneous file-backed views (triggers vm_table_grow on vm_mapped_views/refs) */
    char dir[MAX_PATH];
    CHECK(GetTempPathA(sizeof dir, dir) > 0, "GetTempPathA views");
    enum { NVIEWS = 80 };
    char paths[NVIEWS][MAX_PATH];
    HANDLE hfiles[NVIEWS], hmaps[NVIEWS];
    void *views[NVIEWS];
    memset(hfiles, 0, sizeof hfiles);
    memset(hmaps, 0, sizeof hmaps);
    memset(views, 0, sizeof views);

    int mapped_ok = 0;
    for (int i = 0; i < NVIEWS; i++) {
        snprintf(paths[i], MAX_PATH, "%sw1350_mv_%lu_%d.bin", dir, (unsigned long)GetCurrentProcessId(), i);
        hfiles[i] = CreateFileA(paths[i], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hfiles[i] == INVALID_HANDLE_VALUE) { hfiles[i] = NULL; break; }
        DWORD wr = 0;
        char page[4096];
        memset(page, (char)(i + 1), sizeof page);
        WriteFile(hfiles[i], page, sizeof page, &wr, NULL);
        hmaps[i] = CreateFileMappingA(hfiles[i], NULL, PAGE_READWRITE, 0, 4096, NULL);
        if (!hmaps[i]) break;
        views[i] = MapViewOfFile(hmaps[i], FILE_MAP_READ, 0, 0, 4096);
        if (!views[i]) break;
        /* Close section handle immediately so ONLY vm_mapped_views/refs tracks the live view */
        CloseHandle(hmaps[i]);
        hmaps[i] = NULL;
        mapped_ok++;
    }
    CHECK(mapped_ok == NVIEWS, "mapped %d/%d file views", mapped_ok, NVIEWS);
    if (mapped_ok == NVIEWS) {
        /* Both view 0 and view 79 (past initial 64 cap) must block SetEndOfFile with ERROR_USER_MAPPED_FILE */
        int idx_chk[2] = { 0, NVIEWS - 1 };
        for (int k = 0; k < 2; k++) {
            int idx = idx_chk[k];
            SetFilePointer(hfiles[idx], 0, NULL, FILE_BEGIN);
            BOOL seof = SetEndOfFile(hfiles[idx]);
            DWORD err = GetLastError();
            CHECK(!seof && err == ERROR_USER_MAPPED_FILE,
                  "SetEndOfFile on mapped view[%d] seof=%d err=%lu", idx, (int)seof, (unsigned long)err);
        }
    }
    for (int i = 0; i < NVIEWS; i++) {
        if (views[i]) UnmapViewOfFile(views[i]);
        if (hmaps[i]) CloseHandle(hmaps[i]);
        if (hfiles[i]) CloseHandle(hfiles[i]);
        if (paths[i][0]) DeleteFileA(paths[i]);
    }

    /* SIB4-B3: AWE region allocation/release exercises rstore/rload on awe_gen */
    for (int i = 0; i < 4; i++) {
        void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc(MEM_PHYSICAL)[%d] err=%lu", i, (unsigned long)GetLastError());
        if (p) {
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_RESERVE,
                  "VirtualQuery AWE[%d]", i);
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "VirtualFree AWE[%d]", i);
        }
    }
}

/* ================================================================== SIB-L1 + BO4 cold-path diag (--debug-bo4) */

#ifdef _WIN64
static volatile uint64_t g_bo4_flag __attribute__((used)) = 1;

static uint64_t __attribute__((noinline)) bo4_load_site(void)
{
    uint64_t v = 0;
    __asm__ __volatile__("movq g_bo4_flag(%%rip), %%rax" : "=a"(v) : : "memory");
    /* Also emit REX=0x4C store (4C 89 05 disp32) to verify extended-reg & write-site matching */
    __asm__ __volatile__("movq %%rax, %%r8\n\tmovq %%r8, g_bo4_flag(%%rip)" : : "a"(v) : "r8", "memory");
    return v;
}

static uint64_t __attribute__((noinline)) bo4_sleep_and_test(void)
{
    Sleep(0);
    uint64_t res = 1;
    __asm__ __volatile__(
        "movq %0, %%r8\n\t"
        "testq %%r8, g_bo4_flag(%%rip)\n\t"
        "jz 1f\n\t"
        "movq $1, %0\n\t"
        "1:\n\t"
        : "+a"(res)
        :
        : "r8", "cc", "memory");
    return res;
}
#endif

static DWORD WINAPI dbg_munmap_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 16; i++) {
        void *p = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    }
    return 0;
}

static void WINAPI shutdown_exit_fls_cb(PVOID val)
{
    if (val == (PVOID)(uintptr_t)0x1351u) ExitThread(0x73);
}

static int run_child_shutdown_exit_thread(void)
{
    DWORD slot = FlsAlloc(shutdown_exit_fls_cb);
    if (slot == FLS_OUT_OF_INDEXES) return 10;
    FlsSetValue(slot, (PVOID)(uintptr_t)0x1351u);
    /* Last thread returning triggers tt_process_shutdown -> FLS callback calls ExitThread(0x73) */
    return 0x70;
}

static int run_child_debug_bo4(void)
{
    /* Exercise lock-free munmap TEB scan under TITANIA_DEBUG=1 */
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, dbg_munmap_worker, NULL, 0, NULL);
    for (int i = 0; i < 4; i++) if (ths[i]) { WaitForSingleObject(ths[i], 5000); CloseHandle(ths[i]); }

#ifdef _WIN64
    /* Exercise BO4 cold-path sleep-g-scan under TITANIA_DEBUG=1 */
    volatile uint64_t sink = bo4_load_site() + bo4_sleep_and_test();
    (void)sink;
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pg) return 20;
    ((uint8_t *)pg)[0] = 0xC3;
    DWORD oldp = 0;
    BOOL ok = VirtualProtect(pg, 4096, PAGE_EXECUTE_READ, &oldp);
    VirtualFree(pg, 0, MEM_RELEASE);
    return ok ? 0 : 21;
#else
    return 0;
#endif
}

static int spawn_self_child(const char *arg, const char *env_k1, const char *env_v1,
                            const char *env_k2, const char *env_v2, DWORD *exit_out)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    if (!GetModuleFileNameA(NULL, exe, sizeof exe)) return 0;
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);

    char old1[512] = "", old2[512] = "";
    int had1 = env_k1 ? (GetEnvironmentVariableA(env_k1, old1, sizeof old1) > 0) : 0;
    int had2 = env_k2 ? (GetEnvironmentVariableA(env_k2, old2, sizeof old2) > 0) : 0;
    if (env_k1) SetEnvironmentVariableA(env_k1, env_v1);
    if (env_k2) SetEnvironmentVariableA(env_k2, env_v2);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);

    if (env_k1) SetEnvironmentVariableA(env_k1, had1 ? old1 : NULL);
    if (env_k2) SetEnvironmentVariableA(env_k2, had2 ? old2 : NULL);
    if (!ok) return 0;

    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 0xFFFFFFFFu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_out) *exit_out = ec;
    return w == WAIT_OBJECT_0;
}

static void test_children(void)
{
    /* SIB5C-4 child */
    DWORD ec = 0;
    CHECK(spawn_self_child("--main-fiber-exit", NULL, NULL, NULL, NULL, &ec) && ec == 42,
          "child --main-fiber-exit ec=%lu", (unsigned long)ec);

    /* Review #2: ExitThread inside last-thread process shutdown FLS/detach must exit cleanly, not hang */
    ec = 0;
    CHECK(spawn_self_child("--shutdown-exit-thread", NULL, NULL, NULL, NULL, &ec) && ec == 0x73,
          "child --shutdown-exit-thread ec=%lu", (unsigned long)ec);

    /* SIB5C-11 child under TITANIA_LOADER_POISON=1 */
    ec = 0;
    CHECK(spawn_self_child("--loader-uaf", "TITANIA_LOADER_POISON", "1", NULL, NULL, &ec) && ec == 0,
          "child --loader-uaf (POISON=1) ec=%lu", (unsigned long)ec);

    /* SIB-L1 + BO4 cold-path diag child (full log assertion also runs in run_tests.sh with host TITANIA_DEBUG=1) */
    ec = 0;
    CHECK(spawn_self_child("--debug-bo4", NULL, NULL, NULL, NULL, &ec) && ec == 0,
          "child --debug-bo4 ec=%lu", (unsigned long)ec);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--main-fiber-exit")) return run_child_main_fiber_exit();
    if (argc > 1 && !strcmp(argv[1], "--shutdown-exit-thread")) return run_child_shutdown_exit_thread();
    if (argc > 1 && !strcmp(argv[1], "--loader-uaf")) return run_child_loader_uaf();
    if (argc > 1 && !strcmp(argv[1], "--debug-bo4")) return run_child_debug_bo4();

    test_writewatch();
    test_fiber_convert_createfiber();
    test_suspend_and_term();
    test_fiber_cross_thread_migration();
    test_cow_file_view();
    test_stack_overflow_backtrace();
    test_teardown_and_start_killed();
    test_mapped_views_and_awe();
    test_children();

    if (g_fail) {
        printf("WAVE_1350_CORE_PASS5C_SIBLINGS FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1350_CORE_PASS5C_SIBLINGS OK\n");
    return 0;
}
